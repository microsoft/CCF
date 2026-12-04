-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

module

public import Kv.Model
public import CCF.Execution

@[expose] public section

namespace Kv.Proofs.Identity

open Kv.Model

private theorem find_set_cases {K V : Type} [DecidableEq K]
    (xs : Assoc K V) (key other : K) (value : V)
    : find (set xs key value) other
      = if key = other then some value else find xs other := by
  have erase_find (ys : Assoc K V)
      : find (erase ys key) other = if key = other then none else find ys other := by
    induction ys with
    | nil => simp [erase, find]
    | cons entry ys ih =>
        obtain ⟨k, v⟩ := entry
        by_cases h : key = other <;> by_cases hk : k = key <;>
          by_cases ho : k = other <;> simp_all [erase, find]
  by_cases same : key = other <;> simp [Model.set, find, erase_find, same]

private theorem find_image (db : Data) (m key : String)
    : find (image db m) key = find db (m, key) := by
  induction db with
  | nil => rfl
  | cons entry db ih =>
      rcases entry with ⟨⟨name, k⟩, cell⟩
      by_cases hm : name = m <;> by_cases hk : k = key <;>
        simp_all [image, find, Prod.mk.injEq]

private theorem image_erase (db : Data) (a : String × String) (m : String)
    (absent : a.1 = m → find db a = none)
    : image (erase db a) m = image db m := by
  induction db with
  | nil => rfl
  | cons entry db ih =>
      obtain ⟨⟨name, key⟩, cell⟩ := entry
      obtain ⟨am, ak⟩ := a
      by_cases hm : name = am <;> by_cases hk : key = ak <;>
        by_cases hn : name = m <;> simp_all [erase, image, find, Prod.mk.injEq]

private theorem image_publish_unchanged (db : Data) (v : Nat) (ws : Pending) (m : String)
    (unchanged : ∀ a value, (a, value) ∈ ws → a.1 = m → value = none ∧ find db a = none)
    : image (publish db v ws) m = image db m := by
  induction ws with
  | nil => rfl
  | cons entry ws ih =>
      obtain ⟨a, value⟩ := entry
      have tail := ih (fun b value member => unchanged b value (by simp [member]))
      cases value with
      | none =>
          change image (erase (publish db v ws) a) m = image db m
          rw [image_erase, tail]
          intro same
          have hf := congrArg (fun entries => find entries a.2) tail
          rw [find_image, find_image, ← same] at hf
          exact hf.trans (unchanged a none (by simp) same).2
      | some value =>
          have other : a.1 ≠ m := by
            intro same
            have impossible := (unchanged a (some value) (by simp) same).1
            cases impossible
          have image_set (xs : Data) : image (set xs a { value, version := v }) m = image xs m := by
            obtain ⟨name, key⟩ := a
            simp only [Model.set, image, List.filterMap_cons, other, ↓reduceIte]
            change image (erase xs (name, key)) m = image xs m
            exact image_erase xs (name, key) m (by simp_all)
          exact (image_set _).trans tail

/-- A publication either gives a map a fresh revision or leaves its image and revision alone. -/
private theorem advance_map (s : Store) (ws : Pending) (m : String)
    : (revision (advance s ws).head m).identity = s.nextIdentity
      ∨ (revision (advance s ws).head m = revision s.head m
          ∧ image (advance s ws).head.data m = image s.head.data m) := by
  let effective := fun (entry : (String × String) × Option String) =>
    entry.1.1 == m && (entry.2.isSome || (find s.head.data entry.1).isSome)
  have revisions (xs : Pending) (rs : Assoc String Stamp)
      : find (xs.foldl
          (fun rs (a, value) =>
            if value.isSome || (find s.head.data a).isSome then
              set rs a.1 { version := s.head.version + 1, identity := s.nextIdentity }
            else rs) rs) m
        = if xs.any effective then
            some { version := s.head.version + 1, identity := s.nextIdentity }
          else find rs m := by
    induction xs generalizing rs with
    | nil => rfl
    | cons entry xs ih =>
        obtain ⟨a, value⟩ := entry
        simp only [List.foldl_cons, List.any_cons]
        rw [ih]
        by_cases ht : value.isSome || (find s.head.data a).isSome
        · by_cases hm : a.1 = m
          · simp only [ht, ↓reduceIte, find_set_cases, hm, beq_self_eq_true,
              effective, Bool.true_and, Bool.true_or]
            split <;> rfl
          · have he : effective (a, value) = false := by
              dsimp only [effective]
              have hb : (a.1 == m) = false := beq_eq_false_iff_ne.mpr hm
              rw [hb]
              rfl
            simp only [ht, ↓reduceIte, find_set_cases, hm, he, Bool.false_or]
        · have hf : (value.isSome || (find s.head.data a).isSome) = false :=
            Bool.eq_false_iff.mpr ht
          have he : effective (a, value) = false := by
            dsimp only [effective]
            rw [hf]
            exact Bool.and_false _
          simp only [hf, Bool.false_eq_true, ite_false, he, Bool.false_or]
  have hr := revisions ws s.head.revisions
  change find (advance s ws).head.revisions m = _ at hr
  by_cases changed : ws.any effective
  · left
    rw [ite_eq_left changed] at hr
    unfold revision
    rw [hr]
    rfl
  · right
    constructor
    · rw [ite_eq_right changed] at hr
      exact congrArg (fun x => x.getD {}) hr
    · apply image_publish_unchanged
      intro a value member same
      have h := List.any_eq_false.mp (Bool.eq_false_iff.mpr changed) (a, value) member
      simp only [effective, same, beq_self_eq_true, Bool.true_and] at h
      cases value <;> cases hf : find s.head.data a <;> simp_all

/-- Proof-only retained frames, including snapshots from discarded branches. -/
private structure Archive (frames : List Frame) (next : Nat) : Prop where
  /-- All retained revision identities precede the next publication. -/
  bounded : ∀ f ∈ frames, ∀ m, (revision f m).identity < next
  /-- Equal map revisions identify equal map images throughout this store lifetime. -/
  coherent
    : ∀ f ∈ frames,
      ∀ g ∈ frames,
        ∀ m,
          (revision f m).identity = (revision g m).identity
          → image f.data m = image g.data m

/-- Adding a fresh publication preserves old-branch and new-branch map coherence. -/
private theorem Archive.advance (s : Store) (ws : Pending) (frames : List Frame)
    (valid : Archive frames s.nextIdentity) (head : s.head ∈ frames)
    : Archive ((advance s ws).head :: frames) (s.nextIdentity + 1) := by
  have compare (g : Frame) (member : g ∈ frames) (m : String)
      (same : (revision (Model.advance s ws).head m).identity = (revision g m).identity)
      : image (Model.advance s ws).head.data m = image g.data m := by
    rcases advance_map s ws m with fresh | ⟨unchanged, data⟩
    · have bounded := valid.bounded g member m
      rw [← same, fresh] at bounded
      exact False.elim (Nat.lt_irrefl _ bounded)
    · exact data.trans (valid.coherent s.head head g member m
        ((congrArg Stamp.identity unchanged).symm.trans same))
  constructor
  · intro f member m
    rcases List.mem_cons.mp member with rfl | old
    · rcases advance_map s ws m with fresh | ⟨unchanged, _⟩
      · rw [fresh]; exact Nat.lt_succ_self _
      · rw [unchanged]
        exact Nat.lt_trans (valid.bounded s.head head m) (Nat.lt_succ_self _)
    · exact Nat.lt_trans (valid.bounded f old m) (Nat.lt_succ_self _)
  · intro f hf g hg m same
    rcases List.mem_cons.mp hf with rfl | hf
    · rcases List.mem_cons.mp hg with rfl | hg
      · rfl
      · exact compare g hg m same
    · rcases List.mem_cons.mp hg with rfl | hg
      · exact (compare f hf m same.symm).symm
      · exact valid.coherent f hf g hg m same

/-- Store histories and snapshots use one archive within each live store incarnation. -/
private structure StoreIdentity (s : Store) (frames : List Frame) : Prop where
  /-- The head belongs to the archive. -/
  head : s.head ∈ frames
  /-- Every retained history frame belongs to the archive. -/
  history : ∀ f ∈ s.history, f ∈ frames
  /-- The archive includes the empty placeholder and has fresh identities. -/
  empty : ({} : Frame) ∈ frames
  /-- Revision identities determine data. -/
  valid : Archive frames s.nextIdentity

/-- A new store begins a new identity scope. -/
private theorem initial (term : Nat) : StoreIdentity { term } [{}] := by
  refine ⟨by simp, ?_, by simp, ?_⟩
  · intro f member
    exact member
  · constructor
    · intro f member m
      have same : f = {} := List.mem_singleton.mp member
      subst f
      exact Nat.zero_lt_one
    · intro f hf g hg m _
      have hfg : f = g := (List.mem_singleton.mp hf).trans (List.mem_singleton.mp hg).symm
      rw [hfg]

/-- Publication archives the new head without losing discarded snapshots. -/
private theorem StoreIdentity.advance (s : Store) (frames : List Frame)
    (valid : StoreIdentity s frames) (ws : Pending)
    : StoreIdentity (advance s ws) ((advance s ws).head :: frames) := by
  refine ⟨by simp, ?_, by simp [valid.empty], valid.valid.advance s ws frames valid.head⟩
  intro f member
  rcases List.mem_cons.mp member with rfl | old
  · exact List.mem_cons_self
  · exact List.mem_cons_of_mem _ (valid.history f old)

/-- A history cut either selects an archived frame or the archived empty placeholder. -/
private theorem StoreIdentity.cut (s : Store) (frames : List Frame)
    (valid : StoreIdentity s frames) (v : Nat)
    : atCut s v ∈ frames := by
  unfold atCut
  cases found : s.history.find? (fun f => f.version ≤ v) with
  | none => exact valid.empty
  | some f =>
      exact valid.history f (List.mem_of_find?_eq_some found)

/-- Rollback retains the archive and never recycles its publication counter. -/
private theorem StoreIdentity.rollback (s : Store) (frames : List Frame)
    (valid : StoreIdentity s frames) (v term : Nat)
    : StoreIdentity (rollbackStore s v term) frames := by
  refine ⟨valid.cut s frames (rollbackCut s v), ?_, valid.empty, valid.valid⟩
  intro f member
  exact valid.history f (List.mem_filter.mp member).1

/-- Compaction does not affect the identity archive. -/
private theorem StoreIdentity.compact (s : Store) (frames : List Frame)
    (valid : StoreIdentity s frames) (v : Nat)
    : StoreIdentity (compactStore s v) frames := by
  unfold compactStore
  split
  · exact ⟨valid.head, valid.history, valid.empty, valid.valid⟩
  · exact valid

/-- An available acquisition agrees with any archived original snapshot on that map. -/
private theorem available_image (s : Store) (frames : List Frame)
    (valid : StoreIdentity s frames) (snap : Snapshot) (captured : snap.current ∈ frames)
    (m : String) (accepted : available s snap m = true)
    : image (captureGlobal s snap m).current.data m = image snap.current.data m := by
  have localMember : captureLocal s snap m ∈ frames := by
    unfold captureLocal
    split
    · exact valid.cut s frames snap.current.version
    · exact valid.empty
  have same : revision (captureLocal s snap m) m = revision snap.current m := by
    have h : decide
        (find (captureLocal s snap m).births m = find snap.current.births m
          ∧ revision (captureLocal s snap m) m = revision snap.current m) = true
        ∧ mapAvailable s (captureLocal s snap m) m = true := by
      simpa only [available, Bool.and_eq_true] using accepted
    exact (of_decide_eq_true h.1).2
  have data := valid.valid.coherent _ localMember _ captured m (congrArg Stamp.identity same)
  dsimp only [captureGlobal]
  split <;> exact data

private def Archives := Nat → List Frame

private def AttemptIdentity (w : State) (archives : Archives) (t : Tx) : Prop :=
  (∃ s, find w.stores t.store = some s)
  ∧ ∀ snap, t.snapshot = some snap → snap.current ∈ archives t.store

private structure StateIdentity (w : State) (archives : Archives) : Prop where
  stores : ∀ sid s, find w.stores sid = some s → StoreIdentity s (archives sid)
  txs : ∀ tid t, find w.txs tid = some t → AttemptIdentity w archives t

private theorem bind_ok {α β : Type} {x : Option α} {f : α → Option β} {b : β}
    (h : x.bind f = some b)
    : ∃ a, x = some a ∧ f a = some b := by
  cases x with
  | none => cases h
  | some a => exact ⟨a, rfl, h⟩

private theorem find_mem {K V : Type} [DecidableEq K] (xs : Assoc K V) (k : K) (v : V)
    (found : find xs k = some v)
    : (k, v) ∈ xs := by
  induction xs with
  | nil => cases found
  | cons p xs ih =>
      obtain ⟨a, value⟩ := p
      by_cases same : a = k
      · simp only [find, same, ↓reduceIte, Option.some.injEq] at found
        subst a; subst value
        exact List.mem_cons_self
      · exact List.mem_cons_of_mem _ (ih (by simpa only [find, same, ↓reduceIte] using found))

private theorem find_erase_cases {K V : Type} [DecidableEq K]
    (xs : Assoc K V) (id key : K)
    : find (erase xs id) key = if id = key then none else find xs key := by
  induction xs with
  | nil => simp [erase, find]
  | cons p xs ih =>
      obtain ⟨k, value⟩ := p
      by_cases h : id = key <;> by_cases hk : k = id <;>
        by_cases he : k = key <;> simp_all [erase, find]

private theorem lookup (w : State) (archives : Archives)
    (_valid : StateIdentity w archives) (sid tid : Nat) (s : Store) (t : Tx)
    (found : lookupTx w sid tid = some (s, t))
    : find w.stores sid = some s ∧ find w.txs tid = some t ∧ t.store = sid := by
  obtain ⟨s', hs, rest⟩ := bind_ok found
  obtain ⟨t', ht, rest⟩ := bind_ok rest
  split at rest
  next same =>
    cases rest
    exact ⟨hs, ht, by simpa using same⟩
  next => cases rest

private theorem update_tx (w : State) (archives : Archives)
    (valid : StateIdentity w archives) (tid : Nat) (t : Tx)
    (holds : AttemptIdentity w archives t)
    : StateIdentity { w with txs := set w.txs tid t } archives := by
  refine ⟨valid.stores, ?_⟩
  intro key next found
  rw [find_set_cases] at found
  split at found
  · cases found; exact holds
  · exact valid.txs key next found

private theorem fields (w : State) (archives : Archives) (t next : Tx)
    (valid : AttemptIdentity w archives t)
    (store : next.store = t.store) (snapshot : next.snapshot = t.snapshot)
    : AttemptIdentity w archives next := by
  simpa only [AttemptIdentity, store, snapshot] using valid

private def replace (archives : Archives) (sid : Nat) (frames : List Frame) : Archives :=
  fun other => if other = sid then frames else archives other

private theorem update_store (w : State) (archives : Archives)
    (valid : StateIdentity w archives) (sid : Nat) (s : Store) (frames : List Frame)
    (holds : StoreIdentity s frames)
    (keep
      : ∀ tid t,
          find w.txs tid = some t
          → ∀ snap,
              t.snapshot = some snap → snap.current ∈ replace archives sid frames t.store)
    : StateIdentity { w with stores := set w.stores sid s }
        (replace archives sid frames) := by
  constructor
  · intro key next found
    rw [find_set_cases] at found
    split at found
    next same =>
      cases found
      simpa only [replace, same, ↓reduceIte] using holds
    next different =>
      simpa only [replace, Ne.symm different, ↓reduceIte] using valid.stores key next found
  · intro tid t found
    refine ⟨?_, keep tid t found⟩
    obtain ⟨before, live⟩ := (valid.txs tid t found).1
    by_cases same : sid = t.store
    · exact ⟨s, by simp only [find_set_cases, same, ↓reduceIte]⟩
    · exact ⟨before, by simpa only [find_set_cases, same, ↓reduceIte] using live⟩

private theorem keep_extended (w : State) (archives : Archives)
    (valid : StateIdentity w archives) (sid : Nat) (frames : List Frame)
    (extension : ∀ f ∈ archives sid, f ∈ frames)
    : ∀ tid t,
        find w.txs tid = some t
        → ∀ snap,
            t.snapshot = some snap
            → snap.current ∈ replace archives sid frames t.store := by
  intro tid t found snap captured
  have member := (valid.txs tid t found).2 snap captured
  by_cases same : t.store = sid
  · simp only [replace, same, ↓reduceIte]
    exact extension _ (by simpa only [same] using member)
  · simpa only [replace, same, ↓reduceIte] using member

private theorem operation_fields (t : Tx) (op : Operation)
    : (executeOperation t op).1.store = t.store
      ∧ (executeOperation t op).1.snapshot = t.snapshot := by
  have clear (entries : Assoc String String) (m : String) (tx : Tx)
      : (entries.foldl
          (fun acc (k, _) =>
            { acc with normal := recordOp acc.data acc.normal (.write (m, k) none) })
          tx).store = tx.store
        ∧ (entries.foldl
          (fun acc (k, _) =>
            { acc with normal := recordOp acc.data acc.normal (.write (m, k) none) })
          tx).snapshot = tx.snapshot := by
    induction entries generalizing tx with
    | nil => exact ⟨rfl, rfl⟩
    | cons entry _entries ih => exact ih _
  cases op <;> try exact ⟨rfl, rfl⟩
  case get m k global => cases global <;> exact ⟨rfl, rfl⟩
  case has m k global => cases global <;> exact ⟨rfl, rfl⟩
  case range m lower upper =>
    dsimp only [executeOperation]
    split <;> exact ⟨rfl, rfl⟩
  case clear m => exact clear _ m _

private theorem execute_identity (w next : State) (archives : Archives)
    (valid : StateIdentity w archives) (a : Action) (output : Output)
    (accepted : execute w a = some (next, output))
    : ∃ nextArchives, StateIdentity next nextArchives := by
  cases a with
  | storeCreate sid term =>
      dsimp only [execute] at accepted
      split at accepted
      · cases accepted
      next absent =>
        cases accepted
        refine ⟨_, update_store w archives valid sid _ [{}] (initial term) ?_⟩
        intro tid t live snap captured
        have identity := valid.txs tid t live
        have different : t.store ≠ sid := by
          intro same
          obtain ⟨s, hs⟩ := identity.1
          have hs' : find w.stores sid = some s := same ▸ hs
          simp only [hs', Option.isSome_some] at absent
          exact absent True.intro
        simpa only [replace, different, ↓reduceIte] using identity.2 snap captured
  | storeEnd sid =>
      obtain ⟨_, _, rest⟩ := bind_ok accepted
      try dsimp only at rest
      split at rest
      · cases rest
      next noTx =>
        cases rest
        refine ⟨archives, ?_, ?_⟩
        · intro key s found
          rw [find_erase_cases] at found
          split at found
          · cases found
          · exact valid.stores key s found
        · intro tid t found
          have identity := valid.txs tid t found
          refine ⟨?_, identity.2⟩
          have different : t.store ≠ sid := by
            intro same
            have member := find_mem w.txs tid t found
            have yes : w.txs.any (fun (_, tx) => tx.store == sid) = true :=
              List.any_eq_true.mpr ⟨(tid, t), member, by simp only [same, beq_self_eq_true]⟩
            exact noTx yes
          obtain ⟨s, hs⟩ := identity.1
          refine ⟨s, ?_⟩
          simpa only [find_erase_cases, Ne.symm different, ↓reduceIte] using hs
  | txCreate sid tid =>
      obtain ⟨s, found, rest⟩ := bind_ok accepted
      try dsimp only at rest
      split at rest
      · cases rest
      · cases rest
        exact ⟨archives, update_tx w archives valid tid _ ⟨⟨s, found⟩, by simp⟩⟩
  | txEnd sid tid =>
      obtain ⟨_, _, rest⟩ := bind_ok accepted
      try dsimp only at rest
      cases rest
      refine ⟨archives, valid.stores, ?_⟩
      intro key t found
      rw [find_erase_cases] at found
      split at found
      · cases found
      · exact valid.txs key t found
  | setTerm sid term =>
      obtain ⟨s, found, rest⟩ := bind_ok accepted
      try dsimp only at rest
      split at rest
      · cases rest
      · cases rest
        have inv := valid.stores sid s found
        exact ⟨_, update_store w archives valid sid _ _
          ⟨inv.head, inv.history, inv.empty, inv.valid⟩
          (keep_extended w archives valid sid _ (fun _ h => h))⟩
  | snapshot sid tid =>
      obtain ⟨⟨s, t⟩, found, rest⟩ := bind_ok accepted
      try dsimp only at rest
      obtain ⟨hs, ht, owner⟩ := lookup w archives valid sid tid s t found
      split at rest
      · cases rest
      · cases rest
        refine ⟨archives, update_tx w archives valid tid _ ⟨(valid.txs tid t ht).1, ?_⟩⟩
        intro snap captured
        cases captured
        simpa only [owner] using (valid.stores sid s hs).head
  | acquire sid tid m refuse =>
      obtain ⟨⟨s, t⟩, found, rest⟩ := bind_ok accepted
      try dsimp only at rest
      obtain ⟨_, ht, _⟩ := lookup w archives valid sid tid s t found
      obtain ⟨snap, _, rest⟩ := bind_ok rest
      try dsimp only at rest
      split at rest
      · cases rest
      · split at rest <;> cases rest <;>
          exact ⟨archives, update_tx w archives valid tid _
            (fields w archives t _ (valid.txs tid t ht) rfl rfl)⟩
  | operation sid tid op =>
      obtain ⟨⟨s, t⟩, found, rest⟩ := bind_ok accepted
      try dsimp only at rest
      obtain ⟨_, ht, _⟩ := lookup w archives valid sid tid s t found
      split at rest
      · cases rest
      · cases rest
        exact ⟨archives, update_tx w archives valid tid _
          (fields w archives t _ (valid.txs tid t ht)
            (operation_fields t op).1 (operation_fields t op).2)⟩
  | commitBegin sid tid =>
      obtain ⟨⟨s, t⟩, found, rest⟩ := bind_ok accepted
      try dsimp only at rest
      obtain ⟨_, ht, _⟩ := lookup w archives valid sid tid s t found
      split at rest
      · cases rest
      · cases rest
        exact ⟨archives, update_tx w archives valid tid _
          (fields w archives t _ (valid.txs tid t ht) rfl rfl)⟩
  | apply sid tid =>
      obtain ⟨⟨s, t⟩, found, rest⟩ := bind_ok accepted
      try dsimp only at rest
      obtain ⟨hs, ht, _⟩ := lookup w archives valid sid tid s t found
      split at rest
      · cases rest
      · obtain ⟨store, applied, rest⟩ := bind_ok rest
        unfold tryApply at applied
        split at applied
        · cases applied
          try dsimp only at rest
          cases rest
          have inv := valid.stores sid s hs
          have updated := update_store w archives valid sid _ _
            (inv.advance s (archives sid) t.normal.writes)
            (keep_extended w archives valid sid _ (fun _ h => List.mem_cons_of_mem _ h))
          refine ⟨_, update_tx _ _ updated tid _ ?_⟩
          exact fields _ _ t _ (updated.txs tid t ht) rfl rfl
        · cases applied
  | commitResult sid tid result =>
      obtain ⟨⟨s, t⟩, found, rest⟩ := bind_ok accepted
      try dsimp only at rest
      obtain ⟨_, ht, _⟩ := lookup w archives valid sid tid s t found
      cases phase : t.phase <;> simp only [phase] at rest
      all_goals try split at rest
      all_goals try dsimp only at rest
      all_goals cases rest
      all_goals exact ⟨archives, update_tx w archives valid tid _
        (fields w archives t _ (valid.txs tid t ht) rfl rfl)⟩
  | compact sid requested =>
      obtain ⟨s, found, rest⟩ := bind_ok accepted
      try dsimp only at rest
      cases rest
      exact ⟨_, update_store w archives valid sid _ _
        ((valid.stores sid s found).compact s _ requested)
        (keep_extended w archives valid sid _ (fun _ h => h))⟩
  | rollback sid requested term =>
      obtain ⟨s, found, rest⟩ := bind_ok accepted
      try dsimp only at rest
      split at rest
      · cases rest; exact ⟨archives, valid⟩
      · split at rest
        · cases rest
        · cases rest
          have updated := update_store w archives valid sid _ _
            ((valid.stores sid s found).rollback s _ requested term)
            (keep_extended w archives valid sid _ (fun _ h => h))
          refine ⟨_, updated.stores, ?_⟩
          intro tid t live
          have find_map {V : Type} (xs : Assoc Nat V) (f : V → V) (key : Nat)
              : find (xs.map fun (k, v) => (k, f v)) key = (find xs key).map f := by
            induction xs with
            | nil => rfl
            | cons p xs ih =>
                obtain ⟨k, value⟩ := p
                by_cases same : k = key <;> simp [find, same, ih]
          rw [find_map] at live
          obtain ⟨before, source, same⟩ := Option.map_eq_some_iff.mp live
          subst t
          exact fields _ _ before _ (updated.txs tid before source) rfl rfl

private theorem reachable_identity (w : State) (reachable : transitionSystem.Reachable w)
    : ∃ archives, StateIdentity w archives := by
  induction reachable using @CCF.TransitionSystem.Reachable.rec transitionSystem with
  | initial initialized =>
      cases initialized
      exact ⟨fun _ => [], ⟨by simp [find], by simp [find]⟩⟩
  | @step w next action _ transition ih =>
      obtain ⟨archives, valid⟩ := ih
      obtain ⟨⟨state, output⟩, executed, same⟩ := Option.map_eq_some_iff.mp transition
      cases same
      exact execute_identity w state archives valid action output executed

/-- Every reachable acquisition's revision identity identifies the original snapshot image. -/
theorem reachable_available_image (w : State) (sid tid : Nat) (s : Store) (t : Tx)
    (snap : Snapshot) (m : String) (reachable : transitionSystem.Reachable w)
    (found : lookupTx w sid tid = some (s, t)) (captured : t.snapshot = some snap)
    (accepted : available s snap m = true)
    : image (captureGlobal s snap m).current.data m = image snap.current.data m := by
  obtain ⟨archives, valid⟩ := reachable_identity w reachable
  obtain ⟨hs, ht, owner⟩ := lookup w archives valid sid tid s t found
  have member := (valid.txs tid t ht).2 snap captured
  rw [owner] at member
  exact available_image s (archives sid) (valid.stores sid s hs) snap member m accepted

end Kv.Proofs.Identity
