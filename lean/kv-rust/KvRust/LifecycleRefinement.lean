-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

module

public import KvRust.Lifecycle

@[expose] public section

namespace KvRust

open Aeneas.Std
open Kv.Model

/-- The two constructors establish the relation from empty state. -/
theorem new_matches (encode : List U8 → String) (sid : Nat) (term : U64)
    : WP.spec (CcfKv.engine.Store.new term)
        (fun n =>
          ∃ ow,
            opaqueExecute {} (.storeCreate sid term.val) = some (ow, .unit)
            ∧ StateMatches encode sid n ow) := by
  apply WP.spec_mono (store_new_lifecycle encode term)
  intro n ⟨head, hact, hret, hhv, hhid, _, hg, ht, hi, htx, valid, indexed, aligned, hlive⟩
  let s : Store := {term := term.val}
  let ow : OpaqueState := {
    base := {stores := [(sid, s)]}
    frameIds := [(sid, [0])]
    snapIds := []
  }
  have hs : find ow.base.stores sid = some s := by simp [ow, find]
  have he : opaqueExecute {} (.storeCreate sid term.val) = some (ow, .unit) := by
    simp [opaqueExecute, execute, find, Kv.Model.set, erase, s, ow]
  have hReach := reachable_execute (CCF.TransitionSystem.Reachable.initial rfl) he
  have hFrames : List.Forall₂ FrameOrderEq [s.head] s.history :=
    .cons (.refl _) .nil
  have hRev : RevisionHistory [s.head] := revision_history_new
  have hNatArch : ArchiveConsistent [s.head] n.history.next_identity.val := by
    rw [hi]
    simpa [s] using archive_consistent_new
  have hNatSorted : ∀ f ∈ [s.head], ∀ m, (image f.data m).Pairwise (encKeyLt encode) := by
    intro f hf m
    rw [List.mem_singleton.mp hf]
    exact List.Pairwise.nil
  have hr := history_related (encode := encode) (n := n.history) (natHistory := [s.head])
    (natArchive := [s.head]) (archive := [{}]) hReach hs hFrames hg.symm
    (by change term.val = n.history.term.val; rw [ht])
    hi.symm valid indexed aligned hRev (fun _ hm => hm) hNatArch hNatSorted
    (fun f hm => hm) archive_consistent_new
  have hMetaInit : StoreMetaLive encode n [s.head] :=
    ⟨fun _ _ _ _ hmem => by simp [htx] at hmem,
      fun _ _ _ _ _ hmem => by simp [htx] at hmem⟩
  have hIdsEq : storeFrameIds ow sid = [0] := by simp [ow, storeFrameIds, find]
  have hIdsAligned : FrameIdsAligned n.history (storeFrameIds ow sid) := by
    rw [hIdsEq]
    refine ⟨?_, ?_⟩
    · intro bf hbf i nf hnf
      rw [hact] at hbf hnf
      have hbfEq : bf = head := Option.some.inj hbf.symm
      subst bf
      cases i with
      | zero =>
          have hnfEq : nf = head := Option.some.inj hnf.symm
          subst nf
          simp [hhv, hhid]
      | succ _ => simp at hnf
    · intro rf hrf; rw [hret] at hrf; cases hrf
  refine ⟨
    ow,
    he,
    ⟨
      ⟨
        s,
        [s.head],
        [s.head],
        [{}],
        hs,
        hr,
        hMetaInit,
        by rw [hIdsEq]; rfl,
        hIdsAligned,
        ?_
      ⟩,
      ?_,
      hlive,
      ?_,
      hReach
    ⟩
  ⟩
  · intro id
    simp [htx, find, ow]
  · intro id t ht'
    simp [htx, find] at ht'
  · simp [htx]

private theorem lifecycle_observation (encode : List U8 → String)
    (r : core.result.Result CcfKv.engine.Output CcfKv.engine.Error) (out : Output)
    (h : lifecycleOutput r = some out)
    : ∃ v, r = .Ok v ∧ modelOutput encode v = out := by
  cases r with
  | Err e => cases h
  | Ok v =>
      refine ⟨v, rfl, ?_⟩
      cases v <;> cases h <;> rfl

private theorem refinement_of_lifecycle_post (encode : List U8 → String) (sid : Nat)
    (n : CcfKv.engine.Store) (ow : OpaqueState) (action : Action)
    (wrap : State → OpaqueState)
    (hMap
      : opaqueExecute ow action
        = (execute ow.base action).map fun (w', out) => (wrap w', out))
    (r : core.result.Result CcfKv.engine.Output CcfKv.engine.Error × CcfKv.engine.Store)
    (rel : StateMatches encode sid n ow) (post : State → CcfKv.engine.Store → Prop)
    (hp : LifecycleModelPost n (execute ow.base action) post r)
    (success
      : ∀ w' out,
          execute ow.base action = some (w', out)
          → post w' r.2
          → opaqueTransitionSystem.Reachable (wrap w')
          → StateMatches encode sid r.2 (wrap w'))
    : StepMatches encode sid action n (opaqueExecute ow action) r := by
  rw [hMap]
  cases he : execute ow.base action with
  | none => simpa only [he, Option.map_none, StepMatches, LifecycleModelPost] using hp
  | some pair =>
      obtain ⟨w', out⟩ := pair
      simp only [he, LifecycleModelPost] at hp
      obtain ⟨v, hv, hV⟩ := lifecycle_observation encode r.1 out hp.1
      have hoe : opaqueExecute ow action = some (wrap w', out) := by rw [hMap, he]; rfl
      exact ⟨v, hv, OutputMatches.of_eq hV,
        success w' out he hp.2 (reachable_execute rel.reachable hoe)⟩

private theorem assoc_find_mem {K V : Type} [DecidableEq K] {rows : Assoc K V} {k : K}
    {v : V} (h : find rows k = some v)
    : (k, v) ∈ rows := by
  induction rows with
  | nil => simp [find] at h
  | cons hd tl ih =>
      obtain ⟨rk, rv⟩ := hd
      by_cases he : rk = k
      · subst rk
        simp only [find, ite_true, Option.some.injEq] at h
        subst h
        exact List.mem_cons_self
      · simp only [find, he, ite_false] at h
        exact List.mem_cons_of_mem _ (ih h)

private theorem related_row (encode : List U8 → String) (sid : Nat)
    (n : CcfKv.engine.Store) (ow : OpaqueState) (id : U64) (action : Action)
    (nextSnap : Option CcfKv.engine.Snapshot → Option CcfKv.engine.Snapshot)
    (wrap : State → OpaqueState)
    (hWrapBase : ∀ w', (wrap w').base = w')
    (hWrapFrameIds : ∀ w', (wrap w').frameIds = ow.frameIds)
    (hMap
      : opaqueExecute ow action
        = (execute ow.base action).map fun (w', out) => (wrap w', out))
    {s : Store} {natHistory natArchive archive : List Frame}
    (hs : find ow.base.stores sid = some s)
    (hhist : HistoryMatches encode n.history s natHistory natArchive archive)
    (hMeta : StoreMetaLive encode n natHistory)
    (hIdsLen : (storeFrameIds ow sid).length = natHistory.length)
    (hIdsAligned : FrameIdsAligned n.history (storeFrameIds ow sid))
    (hattempts
      : ∀ q : U64,
          Option.Rel (AttemptMatches encode sid n.history.index natArchive archive)
            (find n.txs.val q) (find ow.base.txs q.val))
    (h : StateMatches encode sid n ow)
    (op
      : Result
          (core.result.Result CcfKv.engine.Output CcfKv.engine.Error
            × CcfKv.engine.Store))
    (before
      : WP.spec op
          (LifecycleModelPost n (execute ow.base action)
            (LifecycleModelRow encode n ow.base sid id natArchive archive nextSnap)))
    (hSnapMeta
      : ∀ w' out old next modelTx snap bf,
          execute ow.base action = some (w', out)
          → find n.txs.val id = some old
          → w' = {ow.base with txs := Kv.Model.set ow.base.txs id.val modelTx}
          → next.snapshot = nextSnap old.snapshot
          → AttemptMatches encode sid n.history.index natArchive archive next modelTx
          → next.snapshot = some snap
          → n.history.activeFrames[0]? = some bf
          → snap.version.val < bf.version.val
          → ∃ rf ∈ n.history.retained.val, rf.version = snap.version)
    (hSnapIdsAfter
      : ∀ w' (n' : CcfKv.engine.Store) index old next,
          n.txs.val[index]? = some (id, old)
          → n'.txs.val = n.txs.val.set index (id, next)
          → next.snapshot = nextSnap old.snapshot
          → ∀ (q : U64) (t : CcfKv.engine.Tx),
              find n'.txs.val q = some t
              → find (wrap w').snapIds q.val = t.snapshot.map (fun s => s.identity.val))
    : WP.spec op (StepMatches encode sid action n (opaqueExecute ow action)) := by
  apply WP.spec_mono before
  intro r hr
  apply refinement_of_lifecycle_post encode sid n ow action wrap hMap r h _ hr
  intro w' out hstep ⟨old, next, modelTx, hfindOld, hw, ⟨hh, hviews, index, hi, hn⟩, hnsEq, ht⟩ reach
  have hpins : storePins r.2 = storePins n := by
    unfold storePins
    rw [hh, hn, txsPins_set_same_views n.txs.val index id old next hi hviews]
  have hlive' : IndexLiveness r.2.history.index (storePins r.2) := by
    rw [hh, hpins]
    exact h.liveness
  have hmeta' : StoreMetaLive encode r.2 natHistory := by
    refine ⟨?_, ?_⟩
    · intro id' t' snap' bf hmem hsnap' hbf hlt
      rw [hh] at hbf ⊢
      rw [hn] at hmem
      rcases List.mem_or_eq_of_mem_set hmem with hold | heq
      · exact hMeta.snapLive id' t' snap' bf hold hsnap' hbf hlt
      · obtain ⟨hidEq, htEq⟩ := Prod.mk.inj heq
        exact hSnapMeta w' out old next modelTx snap' bf hstep hfindOld hw hnsEq ht
          (htEq ▸ hsnap') hbf hlt
    · intro id' t' bm bv gf hmem hvm hgf hb hr'
      rw [hh]
      rw [hn] at hmem
      rcases List.mem_or_eq_of_mem_set hmem with hold | heq
      · exact hMeta.viewLive id' t' bm bv gf hold hvm hgf hb hr'
      · obtain ⟨rfl, rfl⟩ := Prod.mk.inj heq
        exact hMeta.viewLive id' old bm bv gf (List.mem_of_getElem? hi)
          (hviews ▸ hvm) hgf hb hr'
  have hIdsEq : storeFrameIds (wrap w') sid = storeFrameIds ow sid := by
    simp [storeFrameIds, hWrapFrameIds]
  refine replace_attempt h.unique hattempts id index old next modelTx hi hn
    (by rw [hWrapBase, hw])
    (by rw [hWrapBase, hw]; exact hs)
    (by rw [hh]; exact hhist)
    hlive' hmeta'
    (by rw [hIdsEq]; exact hIdsLen)
    (by rw [hh, hIdsEq]; exact hIdsAligned)
    (hSnapIdsAfter w' r.2 index old next hi hn hnsEq)
    (by rw [hh]; exact ht)
    reach
    (by rw [hh]; exact SinglePreservesPins.refl _ _)
    (fun _ hm => hm)
    (fun _ hm => hm)

private theorem lookup_for_lifecycle (encode : List U8 → String) (sid : Nat)
    (n : CcfKv.engine.Store) (w : State) (id : U64)
    {s : Store} {natArchive archive : List Frame}
    (hs : find w.stores sid = some s)
    (hattempts
      : ∀ q : U64,
          Option.Rel (AttemptMatches encode sid n.history.index natArchive archive)
            (find n.txs.val q) (find w.txs q.val))
    : Option.Rel
        (fun t (_, tx) => LifecycleAttempt encode n.history.index natArchive archive t tx)
        (find n.txs.val id) (lookupTx w sid id.val) := by
  have he := lookupRelated_of_attempts hs hattempts id
  cases hn : find n.txs.val id <;> cases hm : lookupTx w sid id.val <;>
    rw [hn, hm] at he
  · exact .none
  · cases he
  · cases he
  · exact .some (LifecycleAttempt.ofMatched (Option.rel_some_some.mp he).2)

/-- Commit initiation preserves the shared state relation. -/
theorem commit_begin_step_matches (encode : List U8 → String) (sid : Nat)
    (n : CcfKv.engine.Store) (ow : OpaqueState) (id : U64)
    (h : StateMatches encode sid n ow)
    : WP.spec (CcfKv.engine.Store.execute n (.CommitBegin id))
        (StepMatches encode sid (.commitBegin sid id.val) n
          (opaqueExecute ow (.commitBegin sid id.val))) := by
  obtain ⟨s, natHistory, natArchive, archive, hs, hhist, hMeta, hIdsLen, hIdsAligned, hattempts⟩ := h.history
  refine related_row encode sid n ow id _ _root_.id (fun w' => { ow with base := w' })
    (fun _ => rfl) (fun _ => rfl) rfl hs hhist hMeta hIdsLen hIdsAligned hattempts h _
    (execute_commit_begin_matches_model encode n ow.base sid id natArchive archive
      (lookup_for_lifecycle encode sid n ow.base id hs hattempts)) ?_ ?_
  · intro _ _ old next _ snap bf _ hfindOld _ hnsEq _ hsnap hbf hlt
    exact hMeta.snapLive id old snap bf (assoc_find_mem hfindOld) (hnsEq.symm.trans hsnap) hbf hlt
  · intro _ n' index old next hidx hn' hnsEq q t hq
    exact snapIds_after_replace_same_snap h.unique h.snapIds hidx hn' hnsEq q t hq

/-- Commit completion preserves the relation even when replication fails. -/
theorem commit_result_step_matches (encode : List U8 → String) (sid : Nat)
    (n : CcfKv.engine.Store) (ow : OpaqueState) (id : U64) (result : CcfKv.engine.Outcome)
    (h : StateMatches encode sid n ow)
    : WP.spec (CcfKv.engine.Store.execute n (.CommitResult id result))
        (StepMatches encode sid (.commitResult sid id.val (modelOutcome result)) n
          (opaqueExecute ow (.commitResult sid id.val (modelOutcome result)))) := by
  obtain ⟨s, natHistory, natArchive, archive, hs, hhist, hMeta, hIdsLen, hIdsAligned, hattempts⟩ := h.history
  cases result <;>
    refine related_row encode sid n ow id _ _root_.id (fun w' => { ow with base := w' })
      (fun _ => rfl) (fun _ => rfl) rfl hs hhist hMeta hIdsLen hIdsAligned hattempts h _
      (execute_commit_result_matches_model encode n ow.base sid id natArchive archive _
        (lookup_for_lifecycle encode sid n ow.base id hs hattempts)) ?_ ?_
  all_goals first
    | (intro _ _ old next _ snap bf _ hfindOld _ hnsEq _ hsnap hbf hlt
       exact hMeta.snapLive id old snap bf (assoc_find_mem hfindOld) (hnsEq.symm.trans hsnap) hbf hlt)
    | (intro _ n' index old next hidx hn' hnsEq q t hq
       exact snapIds_after_replace_same_snap h.unique h.snapIds hidx hn' hnsEq q t hq)

private theorem headFrameId_eq_head {encode : List U8 → String} {n : CcfKv.engine.History}
    {ow : OpaqueState} {sid : Nat} {natHistory : List Frame}
    {prior : List CcfKv.engine.Frame} {head : CcfKv.engine.Frame}
    (aligned : ArchiveAligned encode n natHistory)
    (hIdsLen : (storeFrameIds ow sid).length = natHistory.length)
    (hIdsAligned : FrameIdsAligned n (storeFrameIds ow sid))
    (hframes : n.activeFrames = prior ++ [head])
    : headFrameId ow sid = head.identity.val := by
  obtain ⟨bf0, hbf0, _, _, hsum⟩ := aligned.base
  have hlenAct : n.activeFrames.length = prior.length + 1 := by simp [hframes]
  have hheadAt : n.activeFrames[prior.length]? = some head := by
    rw [hframes, List.getElem?_append_right (Nat.le_refl _), Nat.sub_self]; rfl
  have hidAt := hIdsAligned.active bf0 hbf0 prior.length head hheadAt
  have hsumNat : bf0.version.val + (prior.length + 1) = natHistory.length := by
    simpa [hlenAct] using hsum
  have hpos : bf0.version.val + prior.length = (storeFrameIds ow sid).length - 1 := by
    omega
  rw [hpos] at hidAt
  cases hids : storeFrameIds ow sid with
  | nil =>
      have hne := aligned.nonempty
      have h0 : natHistory.length = 0 := by simpa [hids] using hIdsLen.symm
      omega
  | cons hd tl =>
      rw [hids] at hidAt
      simp only [List.length_cons, Nat.add_sub_cancel, List.reverse_cons] at hidAt
      rw [List.getElem?_append_right (by rw [List.length_reverse]), List.length_reverse,
        Nat.sub_self] at hidAt
      have heq : hd = head.identity.val := Option.some.inj hidAt
      unfold headFrameId
      rw [hids]
      exact heq

/-- Explicit snapshot capture agrees on both guards and frozen metadata. -/
theorem snapshot_step_matches (encode : List U8 → String) (sid : Nat)
    (n : CcfKv.engine.Store) (ow : OpaqueState) (id : U64)
    (h : StateMatches encode sid n ow)
    : WP.spec (CcfKv.engine.Store.execute n (.Snapshot id))
        (StepMatches encode sid (.snapshot sid id.val) n
          (opaqueExecute ow (.snapshot sid id.val))) := by
  obtain ⟨s, natHistory, natArchive, archive, hs, hh, hMeta, hIdsLen, hIdsAligned, hattempts⟩ := h.history
  obtain ⟨prior, head, hf, hhead⟩ := hh.split
  have hHeadId : headFrameId ow sid = head.identity.val :=
    headFrameId_eq_head hh.aligned hIdsLen hIdsAligned hf
  refine related_row encode sid n ow id _
    (fun _ => some {version := head.version, identity := head.identity, term := n.history.term})
    (fun w' => { ow with base := w', snapIds := Kv.Model.set ow.snapIds id.val (headFrameId ow sid) })
    (fun _ => rfl) (fun _ => rfl) rfl hs hh hMeta hIdsLen hIdsAligned hattempts h _ ?_ ?_ ?_
  · apply execute_snapshot_matches_model encode n ow.base sid id natArchive archive prior head hf hh.valid
    have he := lookupRelated_of_attempts hs hattempts id
    cases hn : find n.txs.val id <;> cases hm : lookupTx ow.base sid id.val <;>
      rw [hn, hm] at he
    · exact .none
    · cases he
    · cases he
    · obtain ⟨rfl, hr⟩ := Option.rel_some_some.mp he
      exact .some ⟨LifecycleAttempt.ofMatched hr, hhead.version.symm, hh.global, hh.term⟩
  · intro w' out old next modelTx snap bf hstep hfindOld hw hnsEq ht hsnap hbf hlt
    rw [hnsEq, Option.some.injEq] at hsnap
    subst hsnap
    obtain ⟨bf0, hbf0, hbf0Le, _, _⟩ := hh.aligned.base
    have hbfEq : bf = bf0 := Option.some.inj (hbf.symm.trans hbf0)
    subst hbfEq
    have hinv := opaque_reachable_store_invariants ow sid s h.reachable hs
    have hglLe : s.global ≤ s.head.version := hinv.2.2.1
    have hhv : head.version.val = s.head.version := hhead.version
    dsimp only at hlt
    rw [hh.global] at hglLe
    omega
  · intro _ n' index old next hidx hn' hnsEq q t hq
    rw [hn', find_index_update _ _ _ _ _ _ hidx h.unique, find_set_key] at hq
    dsimp only
    rw [find_set_key]
    by_cases heq : q = id
    · subst heq
      simp only [↓reduceIte, Option.some.injEq] at hq
      subst t
      simp [hnsEq, hHeadId]
    · have hv : q.val ≠ id.val := fun e => heq (UScalar.eq_of_val_eq e)
      rw [ite_eq_right heq] at hq
      rw [ite_eq_right hv]
      exact h.snapIds q t hq

/-- A term update does not alter the history frames or any frozen attempts. -/
theorem set_term_step_matches (encode : List U8 → String) (sid : Nat)
    (n : CcfKv.engine.Store) (ow : OpaqueState) (term : U64)
    (h : StateMatches encode sid n ow)
    : WP.spec (CcfKv.engine.Store.execute n (.SetTerm term))
        (StepMatches encode sid (.setTerm sid term.val) n
          (opaqueExecute ow (.setTerm sid term.val))) := by
  obtain ⟨s, natHistory, natArchive, archive, hs, hh, hMeta, hIdsLen, hIdsAligned, hattempts⟩ := h.history
  apply WP.spec_mono (execute_set_term_matches_model n ow.base sid term s hs hh.term)
  intro r hr
  apply refinement_of_lifecycle_post encode sid n ow _ (fun w' => { ow with base := w' })
    rfl r h _ hr
  intro w' _ _ ⟨he, hn⟩ reach
  have hh' : HistoryMatches encode {n.history with term} {s with term := term.val} natHistory natArchive archive :=
    {hh with
      term := rfl
      indexValid := hh.indexValid.congr rfl rfl rfl
      aligned := ⟨hh.aligned.nonempty, hh.aligned.base, hh.aligned.activeEq,
        hh.aligned.retainedEq, hh.aligned.retainedReuse, hh.aligned.verIndexed⟩}
  have hlive' : IndexLiveness r.2.history.index (storePins r.2) := by
    rw [hn]
    exact h.liveness
  have hmeta' : StoreMetaLive encode r.2 natHistory := by
    rw [hn]
    exact ⟨hMeta.snapLive, hMeta.viewLive⟩
  refine replace_history h.unique hattempts h.snapIds (s' := {s with term := term.val}) ?_
    hmeta' hIdsLen (by rw [hn]; exact hIdsAligned.preserve rfl (fun _ hm => hm)) hlive' ?_
    ?_ ?_ rfl reach ?_ (fun _ hm => hm) (fun _ hm => hm)
  · rw [hn]; exact hh'
  · rw [he]; simp [find_set_key]
  · rw [hn]
  · rw [he]
  · rw [hn]
    exact SinglePreservesPins.refl _ _

private theorem keys_erase {K V : Type} [DecidableEq K] (xs : Assoc K V) (k : K)
    (h : (xs.map Prod.fst).Nodup)
    : ((erase xs k).map Prod.fst).Nodup :=
  (List.filter_sublist.map Prod.fst).nodup h

private theorem keys_set {K V : Type} [DecidableEq K] (xs : Assoc K V) (k : K) (v : V)
    (h : (xs.map Prod.fst).Nodup)
    : ((Kv.Model.set xs k v).map Prod.fst).Nodup := by
  apply List.Nodup.cons _ (keys_erase xs k h)
  intro he
  obtain ⟨⟨a, b⟩, hm, he⟩ := List.mem_map.mp he
  change a = k at he
  subst a
  have hf := (List.mem_filter.mp hm).2
  simp at hf

private theorem erase_missing {K V : Type} [DecidableEq K] (rows : Assoc K V) (k : K)
    (h : find rows k = none)
    : erase rows k = rows := by
  induction rows with
  | nil => rfl
  | cons hd tl ih =>
      obtain ⟨rk, rv⟩ := hd
      by_cases he : rk = k
      · subst rk; simp [find] at h
      · simp only [find, he, ite_false] at h
        have hne : (rk != k) = true := bne_iff_ne.mpr he
        simp only [erase, List.filter_cons, hne, ite_true]
        exact congrArg ((rk, rv) :: ·) (ih h)

/-- Begin agrees with the model's duplicate-ID check and creates a related empty attempt. -/
theorem begin_step_matches (encode : List U8 → String) (sid : Nat)
    (n : CcfKv.engine.Store) (ow : OpaqueState) (id : U64)
    (h : StateMatches encode sid n ow)
    (room : find n.txs.val id = none → n.txs.val.length < Usize.max)
    : WP.spec (CcfKv.engine.Store.execute n (.Begin id))
        (StepMatches encode sid (.txCreate sid id.val) n
          (opaqueExecute ow (.txCreate sid id.val))) := by
  obtain ⟨s, natHistory, natArchive, archive, hs, hhist, hMeta, hIdsLen, hIdsAligned, hattempts⟩ := h.history
  have he : (find ow.base.txs id.val).isSome = (find n.txs.val id).isSome := by
    have hr := hattempts id
    cases hn : find n.txs.val id <;> cases hw : find ow.base.txs id.val <;>
      rw [hn, hw] at hr <;> cases hr <;> rfl
  apply WP.spec_mono
    (execute_begin_matches_model encode n ow.base sid id s natArchive archive hs he room)
  intro r hr
  apply refinement_of_lifecycle_post encode sid n ow _
    (fun w' => { ow with base := w', snapIds := Kv.Model.erase ow.snapIds id.val }) rfl r
    h _ hr
  intro w' _ hstep ⟨hw, hh, hn, ht⟩ reach
  have hmiss : find n.txs.val id = none := by
    cases hfind : find n.txs.val id with
    | none => rfl
    | some _ =>
        have hsome : (find ow.base.txs id.val).isSome = true := by rw [he, hfind]; rfl
        simp [execute, hs, hsome] at hstep
  have hlive' : IndexLiveness r.2.history.index (storePins r.2) := by
    have hpins : storePins r.2 = storePins n := by
      unfold storePins
      rw [hh, hn, Kv.Model.set, erase_missing n.txs.val id hmiss]
      simp [txsPins, txPins, lifecycleNewTx, alloc.vec.Vec.new]
    rw [hh, hpins]
    exact h.liveness
  have hmeta' : StoreMetaLive encode r.2 natHistory := by
    refine ⟨?_, ?_⟩
    · intro id' t' snap' bf hmem hsnap' hbf hlt
      rw [hh] at hbf ⊢
      rw [hn, Kv.Model.set, erase_missing n.txs.val id hmiss] at hmem
      rcases List.mem_cons.mp hmem with heq | hold
      · obtain ⟨rfl, rfl⟩ := Prod.mk.inj heq
        simp [lifecycleNewTx] at hsnap'
      · exact hMeta.snapLive id' t' snap' bf hold hsnap' hbf hlt
    · intro id' t' bm bv gf hmem hvm hgf hb hr'
      rw [hh]
      rw [hn, Kv.Model.set, erase_missing n.txs.val id hmiss] at hmem
      rcases List.mem_cons.mp hmem with heq | hold
      · obtain ⟨rfl, rfl⟩ := Prod.mk.inj heq
        simp [lifecycleNewTx, alloc.vec.Vec.new] at hvm
      · exact hMeta.viewLive id' t' bm bv gf hold hvm hgf hb hr'
  refine ⟨
    ⟨
      s,
      natHistory,
      natArchive,
      archive,
      ?_,
      ?_,
      hmeta',
      hIdsLen,
      by rw [hh]; exact hIdsAligned,
      ?_
    ⟩,
    ?_,
    hlive',
    ?_,
    reach
  ⟩
  · rw [hw]; exact hs
  · rw [hh]; exact hhist
  · intro q
    rw [hh, hn, hw, find_set_key, find_set_key]
    by_cases eq : q = id
    · subst q
      simpa using Option.Rel.some ht.related
    · have hv : q.val ≠ id.val := fun he => eq (UScalar.eq_of_val_eq he)
      simpa [eq, hv] using hattempts q
  · intro q t hq
    rw [hn, find_set_key] at hq
    dsimp only
    rw [find_erase_key]
    by_cases eq : q = id
    · subst eq
      simp only [↓reduceIte, Option.some.injEq] at hq
      subst t
      simp [lifecycleNewTx]
    · have hv : q.val ≠ id.val := fun e => eq (UScalar.eq_of_val_eq e)
      rw [ite_eq_right eq] at hq
      rw [ite_eq_right hv]
      exact h.snapIds q t hq
  · rw [hn]
    exact keys_set _ _ _ h.unique

/-- End releases the attempt's pins, erases its row, prunes unneeded compacted
retained metadata, and retires freed nodes, or rejects without mutation. -/
theorem end_step_matches (encode : List U8 → String) (inj : Function.Injective encode)
    (sid : Nat) (n : CcfKv.engine.Store) (ow : OpaqueState) (id : U64)
    (h : StateMatches encode sid n ow)
    (queueRoom
      : 2
            * (n.history.index.values.dirs.val.length
                + n.history.index.values.rows.val.length)
          + 1
        ≤ Usize.max)
    : WP.spec (CcfKv.engine.Store.execute n (.End id))
        (StepMatches encode sid (.txEnd sid id.val) n
          (opaqueExecute ow (.txEnd sid id.val))) := by
  obtain ⟨s, natHistory, natArchive, archive, hs, hhist, hMeta, hIdsLen, hIdsAligned, hattempts⟩ := h.history
  have he : (lookupTx ow.base sid id.val).isSome = (find n.txs.val id).isSome := by
    have hr := lookupRelated_of_attempts hs hattempts id
    cases hn : find n.txs.val id <;> cases hw : lookupTx ow.base sid id.val <;>
      rw [hn, hw] at hr <;> cases hr <;> rfl
  obtain ⟨baseFrame, hbase0, _, _, _⟩ := hhist.aligned.base
  apply WP.spec_mono
    (execute_end_matches_model n ow.base sid id he h.unique baseFrame hbase0 hhist.valid
      h.liveness queueRoom)
  intro r hr
  apply refinement_of_lifecycle_post encode sid n ow _
    (fun w' => { ow with base := w', snapIds := Kv.Model.erase ow.snapIds id.val }) rfl r
    h _ hr
  intro w' _ _ ⟨hw, hlogEq, hglobalEq, htermEq, hidentEq, hreuseEq, hn, hlive',
    hpres, hretSub, hretDone⟩ reach
  have hactEq : r.2.history.activeFrames = n.history.activeFrames := by
    unfold CcfKv.engine.History.activeFrames; rw [hlogEq]
  have hpresFrames : IndexPreservesPins n.history.index r.2.history.index
      (framePins r.2.history.activeFrames ++ txsPins r.2.txs.val) := hpres
  have hidxValid' : HistoryIndexValid r.2.history :=
    hhist.indexValid.of_preserves_pins hlive'.valid hpresFrames
      (fun f' hf' => Or.inr ⟨f', hactEq ▸ hf', rfl⟩)
      (fun rf hrf => hhist.indexValid.retainedEmpty rf (hretSub rf hrf))
  have haligned' : ArchiveAligned encode r.2.history natHistory :=
    hhist.aligned.of_preserves_pins hhist.indexValid hpresFrames hactEq
      hretSub hglobalEq hreuseEq
  have hmeta' : StoreMetaLive encode r.2 natHistory :=
    store_meta_live_after_prune inj hMeta hhist.aligned haligned'
      (fun row hrow => by rw [hn] at hrow; exact (List.mem_filter.mp hrow).1)
      (by rw [hactEq]; exact List.mem_of_getElem? hbase0)
      (fun f hf => by
        rcases List.mem_append.mp hf with hact | hret
        · exact Or.inl (List.mem_append_left _ (hactEq.symm ▸ hact))
        · rcases hretDone f hret with hkept | hfalse
          · exact Or.inl (List.mem_append_right _ hkept)
          · exact Or.inr (Or.inr hfalse))
  have hhist' : HistoryMatches encode r.2.history s natHistory natArchive archive :=
    history_related reach (by rw [hw]; exact hs) hhist.frames
      (by rw [hglobalEq]; exact hhist.global)
      (by rw [htermEq]; exact hhist.term)
      (by rw [hidentEq]; exact hhist.identity)
      (by rw [hlogEq]; exact hhist.valid) hidxValid' haligned'
      hhist.revisions hhist.natSub
      (by rw [hidentEq]; exact hhist.nativeArchive)
      hhist.natSorted hhist.modelSub hhist.modelArchive
  refine ⟨⟨s, natHistory, natArchive, archive, ?_, hhist', hmeta', hIdsLen,
      hIdsAligned.preserve hactEq hretSub, ?_⟩, ?_, hlive', ?_, reach⟩
  · rw [hw]; exact hs
  · intro q
    rw [hn, hw, find_erase_key, find_erase_key]
    by_cases eq : q = id
    · subst q
      simp
    · have hv : q.val ≠ id.val := fun he => eq (UScalar.eq_of_val_eq he)
      simp only [eq, hv, ite_false]
      have hprev := hattempts q
      cases hfq : find n.txs.val q with
      | none =>
          rw [hfq] at hprev
          cases hfm : find ow.base.txs q.val with
          | none => exact .none
          | some _ => rw [hfm] at hprev; cases hprev
      | some t =>
          rw [hfq] at hprev
          cases hfm : find ow.base.txs q.val with
          | none => rw [hfm] at hprev; cases hprev
          | some tx =>
              rw [hfm] at hprev
              have hmemAfter : (q, t) ∈ r.2.txs.val := by
                have hfq' : find r.2.txs.val q = some t := by
                  rw [hn, find_erase_key, ite_eq_right eq, hfq]
                exact assoc_find_mem hfq'
              have hsub : ∀ row ∈ t.views.val, ∀ r_1 ∈ viewPins row.2, r_1 ∈ storePins r.2 :=
                fun row hrow r_1 hr1 =>
                  List.mem_append_right _ (List.mem_flatMap.mpr
                    ⟨(q, t), hmemAfter, List.mem_flatMap.mpr ⟨row, hrow, hr1⟩⟩)
              exact .some ((Option.rel_some_some.mp hprev).withPreservedPins hpres hsub
                (fun _ hm => hm) (fun _ hm => hm))
  · intro q t hq
    rw [hn, find_erase_key] at hq
    dsimp only
    rw [find_erase_key]
    by_cases eq : q = id
    · subst eq; simp at hq
    · have hv : q.val ≠ id.val := fun e => eq (UScalar.eq_of_val_eq e)
      rw [ite_eq_right eq] at hq
      rw [ite_eq_right hv]
      exact h.snapIds q t hq
  · rw [hn]
    exact keys_erase _ _ h.unique

end KvRust
