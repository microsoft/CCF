-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

module

public import KvRust.RadixLiveness

import all Aeneas.Data.List.List

@[expose] public section

namespace KvRust

open Aeneas.Std

abbrev NativeRetireQueue := CcfKv.retire_queue.RetireQueue

def retirementSlot (capacity head offset : Nat) : Nat :=
  if offset < capacity - head then head + offset else offset - (capacity - head)

structure RetirementQueueView (queue : NativeRetireQueue) (entries : List U32)
    : Prop where
  size : queue.len.val = entries.length
  capacity : entries.length ≤ queue.slots.val.length
  head : queue.head.val ≤ queue.slots.val.length
  wrapped : 0 < queue.slots.val.length → queue.head.val < queue.slots.val.length
  entry
    : ∀ i,
        i < entries.length
        → queue.slots.val[retirementSlot queue.slots.val.length queue.head.val i]?
          = entries[i]?

private theorem retirement_slot_bound {capacity head offset : Nat}
    (inside : head < capacity) (offsetBound : offset ≤ capacity)
    : retirementSlot capacity head offset < capacity := by
  unfold retirementSlot
  split <;> omega

private theorem retirement_slot_shift {capacity head offset : Nat}
    (inside : head < capacity) (offsetBound : offset + 1 < capacity)
    : retirementSlot capacity (retirementSlot capacity head 1) offset
      = retirementSlot capacity head (offset + 1) := by
  unfold retirementSlot
  split <;> split <;> split <;> omega

private theorem retirement_slot_matches (queue : NativeRetireQueue) (offset : Usize)
    (head : queue.head.val ≤ queue.slots.val.length)
    : WP.spec (CcfKv.retire_queue.RetireQueue.slot queue offset)
        (fun i =>
          i.val = retirementSlot queue.slots.val.length queue.head.val offset.val) := by
  unfold CcfKv.retire_queue.RetireQueue.slot
  have length : (alloc.vec.Vec.len queue.slots).val = queue.slots.val.length :=
    alloc.vec.Vec.len_val queue.slots
  have space := alloc.vec.Vec.len_ineq queue.slots
  apply WP.spec_bind
    (Usize.sub_spec (x := alloc.vec.Vec.len queue.slots) (y := queue.head) (by omega))
  intro suffix sub
  by_cases run : offset < suffix
  · have below : offset.val < suffix.val := run
    rw [ite_eq_left run]
    apply WP.spec_mono (Usize.add_spec (x := queue.head) (y := offset) (by omega))
    intro i hi
    have right : offset.val < queue.slots.val.length - queue.head.val := by omega
    simpa [retirementSlot, right] using hi
  · have beyond : suffix.val ≤ offset.val := Nat.le_of_not_gt run
    rw [ite_eq_right run]
    apply WP.spec_mono (Usize.sub_spec (x := offset) (y := suffix) beyond)
    intro i hi
    have right : ¬offset.val < queue.slots.val.length - queue.head.val := by omega
    have eq : suffix.val = queue.slots.val.length - queue.head.val := by omega
    simpa [retirementSlot, right, eq] using hi.1

theorem retirement_queue_new
    : WP.spec CcfKv.retire_queue.RetireQueue.new
        (fun queue => RetirementQueueView queue []) := by
  rw [CcfKv.retire_queue.RetireQueue.new, WP.spec_ok]
  exact ⟨rfl, by simp, by simp, by simp, by simp⟩

theorem retirement_queue_len (queue : NativeRetireQueue) (entries : List U32)
    (view : RetirementQueueView queue entries)
    : WP.spec (CcfKv.retire_queue.RetireQueue.impl.len queue)
        (fun n => n.val = entries.length) := by
  rw [CcfKv.retire_queue.RetireQueue.impl.len, WP.spec_ok]
  exact view.size

theorem retirement_queue_is_empty (queue : NativeRetireQueue) (entries : List U32)
    (view : RetirementQueueView queue entries)
    : WP.spec (CcfKv.retire_queue.RetireQueue.is_empty queue) (· = entries.isEmpty) := by
  rw [CcfKv.retire_queue.RetireQueue.is_empty, WP.spec_ok]
  have empty : queue.len = 0#usize ↔ entries = [] := by
    rw [← List.length_eq_zero_iff, ← view.size]
    exact ⟨fun h => h ▸ rfl, fun h => UScalar.eq_of_val_eq h⟩
  cases entries <;> simp_all

theorem retirement_queue_get (queue : NativeRetireQueue) (entries : List U32)
    (view : RetirementQueueView queue entries) (offset : Usize)
    : WP.spec (CcfKv.retire_queue.RetireQueue.get queue offset)
        (fun found => found = entries[offset.val]?) := by
  unfold CcfKv.retire_queue.RetireQueue.get
  have len := view.size
  have room := view.capacity
  by_cases run : offset < queue.len
  · have h : offset.val < queue.len.val := run
    have inside : offset.val < entries.length := by omega
    have head : queue.head.val < queue.slots.val.length := view.wrapped (by omega)
    rw [ite_eq_left run]
    apply WP.spec_bind (retirement_slot_matches queue offset view.head)
    intro i selected
    have valid : i.val < queue.slots.val.length := by
      rw [selected]
      exact retirement_slot_bound head (by omega)
    rw [alloc.vec.Vec.index_slice_index]
    apply WP.spec_bind (alloc.vec.Vec.index_usize_spec queue.slots i valid)
    intro link found
    rw [WP.spec_ok, found, ← List.getElem?_eq_getElem valid, selected]
    exact view.entry offset.val inside
  · have outside : entries.length ≤ offset.val := by
      have no : ¬offset.val < queue.len.val := run
      omega
    simp [run, List.getElem?_eq_none outside]

theorem retirement_queue_pop (queue : NativeRetireQueue) (entries : List U32)
    (view : RetirementQueueView queue entries)
    : WP.spec (CcfKv.retire_queue.RetireQueue.pop_front queue)
        (fun (item, after) =>
          item = entries.head? ∧ RetirementQueueView after entries.tail) := by
  unfold CcfKv.retire_queue.RetireQueue.pop_front
  have size := view.size
  have capacity := view.capacity
  have zero : (0#usize : Usize).val = 0 := rfl
  have one : (1#usize : Usize).val = 1 := rfl
  cases entries with
  | nil =>
      have empty : queue.len = 0#usize := UScalar.eq_of_val_eq size
      simpa [empty] using view
  | cons first tail =>
      have full : 0 < queue.len.val := by simp at size; omega
      have nonempty : queue.len ≠ 0#usize := fun h => by rw [h] at full; omega
      have head : queue.head.val < queue.slots.val.length := view.wrapped (by omega)
      rw [ite_eq_right nonempty, alloc.vec.Vec.index_slice_index]
      apply WP.spec_bind (alloc.vec.Vec.index_usize_spec queue.slots queue.head head)
      intro link read
      have firstEq : link = first := by
        have eq := view.entry 0 (by simp)
        have physical : retirementSlot queue.slots.val.length queue.head.val 0 = queue.head.val := by
          unfold retirementSlot
          split <;> omega
        rw [physical, List.getElem?_eq_getElem head, ← read] at eq
        exact Option.some.inj eq
      apply WP.spec_bind (retirement_slot_matches queue 1#usize view.head)
      intro i shift
      apply WP.spec_bind (Usize.sub_spec (x := queue.len) (y := 1#usize) (by omega))
      intro len smaller
      rw [WP.spec_ok]
      have inside : i.val < queue.slots.val.length := by
        rw [shift, one]
        exact retirement_slot_bound head (by omega)
      refine ⟨congrArg some firstEq, ⟨?_, ?_, Nat.le_of_lt inside, fun _ => inside, ?_⟩⟩
      · change len.val = tail.length
        simp only [List.length_cons] at size
        omega
      · change tail.length ≤ queue.slots.val.length
        simp only [List.length_cons] at capacity
        omega
      · intro offset h
        change offset < tail.length at h
        change queue.slots.val[retirementSlot queue.slots.val.length i.val offset]? = tail[offset]?
        have within : offset + 1 < queue.slots.val.length := by
          simp only [List.length_cons] at capacity
          omega
        rw [shift, one, retirement_slot_shift head within]
        exact view.entry (offset + 1) (by simpa using Nat.succ_lt_succ h)

private theorem retirement_copy (queue : NativeRetireQueue) (entries : List U32)
    (view : RetirementQueueView queue entries) (capacity : Usize)
    : WP.spec
        (CcfKv.retire_queue.RetireQueue.grow_loop queue.slots queue.head queue.len
          (alloc.vec.Vec.with_capacity U32 capacity) 0#usize)
        (fun out => out.val = entries) := by
  have size := view.size
  have room := view.capacity
  have maxSize := alloc.vec.Vec.len_ineq queue.slots
  unfold CcfKv.retire_queue.RetireQueue.grow_loop
  apply loop.spec_decr_nat (fun (_, i) => entries.length - (i : Usize).val)
    (fun (out, i) => i.val ≤ entries.length ∧ out.val = entries.take i.val)
    _ _ _
  · rintro ⟨out, i⟩ ⟨hi, written⟩
    dsimp only at hi written ⊢
    unfold CcfKv.retire_queue.RetireQueue.grow_loop.body
    by_cases run : i < queue.len
    · have h : i.val < queue.len.val := run
      have within : i.val < entries.length := by omega
      have head : queue.head.val < queue.slots.val.length := view.wrapped (by omega)
      rw [ite_eq_left run]
      apply WP.spec_bind (retirement_slot_matches queue i view.head)
      intro index located
      have inside : index.val < queue.slots.val.length := by
        rw [located]
        exact retirement_slot_bound head (by omega)
      rw [alloc.vec.Vec.index_slice_index]
      apply WP.spec_bind (alloc.vec.Vec.index_usize_spec queue.slots index inside)
      intro item read
      have source := view.entry i.val within
      rw [← located, List.getElem?_eq_getElem inside, ← read,
        List.getElem?_eq_getElem within, Option.some.injEq] at source
      have used : out.val.length = i.val := by simp [written, Nat.min_eq_left hi]
      apply WP.spec_bind (alloc.vec.Vec.push_spec out item (by omega))
      intro next copied
      have one : (1#usize : Usize).val = 1 := rfl
      apply WP.spec_bind (Usize.add_spec (x := i) (y := 1#usize) (by omega))
      intro j nextOffset
      have succ : j.val = i.val + 1 := by omega
      rw [WP.spec_ok]
      dsimp only
      refine ⟨⟨by omega, ?_⟩, by omega⟩
      rw [copied, written, source, succ, List.take_succ_eq_append_getElem within]
    · have atEnd : entries.length ≤ i.val := by
        have no : ¬ i.val < queue.len.val := run
        omega
      rw [ite_eq_right run, WP.spec_ok]
      simpa [List.take_of_length_le atEnd] using written
  · simp [alloc.vec.Vec.with_capacity]

private theorem retirement_grow (queue : NativeRetireQueue) (entries : List U32)
    (view : RetirementQueueView queue entries)
    (room : 2 * queue.slots.val.length + 1 ≤ Usize.max)
    : WP.spec (CcfKv.retire_queue.RetireQueue.grow queue)
        (fun after =>
          RetirementQueueView after entries
          ∧ after.len.val < after.slots.val.length) := by
  unfold CcfKv.retire_queue.RetireQueue.grow
  have two : (2#usize : Usize).val = 2 := rfl
  have one : (1#usize : Usize).val = 1 := rfl
  have zero : (0#usize : Usize).val = 0 := rfl
  have old : (alloc.vec.Vec.len queue.slots).val = queue.slots.val.length :=
    alloc.vec.Vec.len_val queue.slots
  apply WP.spec_bind
    (Usize.mul_spec (x := 2#usize) (y := alloc.vec.Vec.len queue.slots)
      (by rw [two, old]; omega))
  intro doubled mul
  rw [two, old] at mul
  apply WP.spec_bind (Usize.add_spec (x := doubled) (y := 1#usize) (by omega))
  intro capacity increased
  have size : capacity.val = 2 * queue.slots.val.length + 1 := by omega
  have length := view.capacity
  have len := view.size
  apply WP.spec_bind (retirement_copy queue entries view capacity)
  intro copied ordered
  apply WP.spec_bind
    (alloc.vec.Vec.resize_spec core.clone.CloneU32 copied capacity 0#u32 rfl)
  intro slots resized
  have expanded : slots.val = entries ++ List.replicate (capacity.val - entries.length) 0#u32 := by
    rw [resized, ordered, List.resize, List.take_of_length_le (by omega)]
    simp
  have slotsSize : slots.val.length = capacity.val := by
    rw [expanded, List.length_append, List.length_replicate]
    omega
  rw [WP.spec_ok]
  refine ⟨
    ⟨
      len,
      by simpa [slotsSize] using (show entries.length ≤ capacity.val by omega),
      by simp,
      fun h => h,
      ?_
    ⟩,
    ?_
  ⟩
  · intro j hj
    change slots.val[retirementSlot slots.val.length (0#usize : Usize).val j]? = entries[j]?
    have direct : retirementSlot slots.val.length (0#usize : Usize).val j = j := by
      have within : j < slots.val.length := by omega
      simp [retirementSlot, zero, within]
    rw [direct, expanded, List.getElem?_append_left hj]
  · change queue.len.val < slots.val.length
    omega

private theorem retirement_shrink_copy (queue : NativeRetireQueue) (entries : List U32)
    (view : RetirementQueueView queue entries) (capacity : Usize)
    : WP.spec
        (CcfKv.retire_queue.RetireQueue.shrink_if_sparse_loop queue.slots queue.head
          queue.len (alloc.vec.Vec.with_capacity U32 capacity) 0#usize)
        (fun copied => copied.val = entries) := by
  unfold CcfKv.retire_queue.RetireQueue.shrink_if_sparse_loop
  have len := view.size
  have cap := view.capacity
  apply loop.spec_decr_nat (fun (_, i) => queue.len.val - (i : Usize).val)
    (fun (acc, i) => i.val ≤ entries.length ∧ acc.val = entries.take i.val)
    _ _ _
  · rintro ⟨acc, i⟩ ⟨bound, soFar⟩
    dsimp only at bound soFar ⊢
    unfold CcfKv.retire_queue.RetireQueue.shrink_if_sparse_loop.body
    by_cases more : i < queue.len
    · rw [ite_eq_left more]
      have ilt : i.val < entries.length := by
        have : i.val < queue.len.val := more
        omega
      apply WP.spec_bind (retirement_slot_matches queue i view.head)
      intro index computed
      have within : index.val < queue.slots.val.length := by
        have hlen := view.capacity
        have hhead := view.wrapped (by omega)
        have hslot : retirementSlot queue.slots.val.length queue.head.val i.val
            < queue.slots.val.length := by
          unfold retirementSlot; split <;> omega
        omega
      have item : queue.slots.val[index.val]? = entries[i.val]? := by
        rw [computed]
        exact view.entry i.val ilt
      have someEntry : ∃ e, entries[i.val]? = some e := ⟨entries[i.val], List.getElem?_eq_getElem ilt⟩
      obtain ⟨e, he⟩ := someEntry
      have atIdx : queue.slots.val[index.val]? = some e := item.trans he
      apply WP.spec_bind
        (alloc.vec.Vec.index_usize_spec queue.slots index (by omega))
      intro val hval
      have hvalEq : val = e := by
        have hget : queue.slots.val[index.val]? = some val := by
          rw [List.getElem?_eq_getElem within]; exact congrArg some hval.symm
        exact Option.some.inj (hget.symm.trans atIdx)
      have roomPush : acc.val.length < Usize.max := by
        have hlenMax : queue.len.val ≤ Usize.max := by scalar_tac
        rw [soFar, List.length_take]; omega
      apply WP.spec_bind (alloc.vec.Vec.push_spec acc val roomPush)
      intro pushed hpushed
      have one : (1#usize : Usize).val = 1 := rfl
      have hlenMax : queue.len.val ≤ Usize.max := by scalar_tac
      apply WP.spec_bind (Usize.add_spec (x := i) (y := 1#usize) (by omega))
      intro next hnext
      rw [WP.spec_ok]
      dsimp only
      refine ⟨⟨by omega, ?_⟩, by omega⟩
      rw [hpushed, soFar, hvalEq, show next.val = i.val + 1 by omega,
        List.take_succ_eq_append_getElem ilt]
      have : entries[i.val] = e := Option.some.inj ((List.getElem?_eq_getElem ilt).symm.trans he)
      rw [this]
    · rw [ite_eq_right more, WP.spec_ok]
      dsimp only
      have hge : queue.len.val ≤ i.val := Nat.not_lt.mp more
      have heq : i.val = entries.length := by omega
      rw [soFar, heq, List.take_length]
  · refine ⟨Nat.zero_le _, ?_⟩
    simp [alloc.vec.Vec.with_capacity]

theorem retirement_queue_shrink_if_sparse (queue : NativeRetireQueue) (entries : List U32)
    (view : RetirementQueueView queue entries)
    : WP.spec (CcfKv.retire_queue.RetireQueue.shrink_if_sparse queue)
        (fun after => RetirementQueueView after entries) := by
  unfold CcfKv.retire_queue.RetireQueue.shrink_if_sparse
  have old : (alloc.vec.Vec.len queue.slots).val = queue.slots.val.length :=
    alloc.vec.Vec.len_val queue.slots
  by_cases hsmall : alloc.vec.Vec.len queue.slots ≤ 64#usize
  · rw [ite_eq_left hsmall, WP.spec_ok]; exact view
  · rw [ite_eq_right hsmall]
    have hgt64 : 64 < queue.slots.val.length := by
      have : ¬(alloc.vec.Vec.len queue.slots).val ≤ (64#usize : Usize).val := hsmall
      have h64 : (64#usize : Usize).val = 64 := rfl
      omega
    have h4 : (4#usize : Usize).val = 4 := rfl
    apply WP.spec_bind
      (Usize.div_spec (x := alloc.vec.Vec.len queue.slots) (y := 4#usize) (by omega))
    intro quarter hq
    rw [old, h4] at hq
    by_cases hdense : queue.len ≥ quarter
    · rw [ite_eq_left hdense, WP.spec_ok]; exact view
    · rw [ite_eq_right hdense]
      have hltQ : queue.len.val < quarter.val := Nat.not_le.mp hdense
      have hslotsMax : queue.slots.val.length ≤ Usize.max := by scalar_tac
      have two : (2#usize : Usize).val = 2 := rfl
      have one : (1#usize : Usize).val = 1 := rfl
      have zero : (0#usize : Usize).val = 0 := rfl
      apply WP.spec_bind (Usize.mul_spec (x := 2#usize) (y := queue.len) (by rw [two]; omega))
      intro doubled hmul
      rw [two] at hmul
      apply WP.spec_bind (Usize.add_spec (x := doubled) (y := 1#usize) (by rw [one]; omega))
      intro capacity hcap
      have size : capacity.val = 2 * queue.len.val + 1 := by rw [one] at hcap; omega
      have len := view.size
      apply WP.spec_bind (retirement_shrink_copy queue entries view capacity)
      intro copied ordered
      apply WP.spec_bind
        (alloc.vec.Vec.resize_spec core.clone.CloneU32 copied capacity 0#u32 rfl)
      intro slots resized
      have expanded : slots.val = entries ++ List.replicate (capacity.val - entries.length) 0#u32 := by
        rw [resized, ordered, List.resize, List.take_of_length_le (by omega)]
        simp
      have slotsSize : slots.val.length = capacity.val := by
        rw [expanded, List.length_append, List.length_replicate]
        omega
      rw [WP.spec_ok]
      refine ⟨len, by simpa [slotsSize] using (show entries.length ≤ capacity.val by omega),
        by simp, fun h => h, ?_⟩
      intro j hj
      change slots.val[retirementSlot slots.val.length (0#usize : Usize).val j]? = entries[j]?
      have direct : retirementSlot slots.val.length (0#usize : Usize).val j = j := by
        have within : j < slots.val.length := by omega
        simp [retirementSlot, zero, within]
      rw [direct, expanded, List.getElem?_append_left hj]

private theorem retirement_slot_injective {capacity head a b : Nat}
    (inside : head < capacity) (ha : a < capacity) (hb : b < capacity)
    (same : retirementSlot capacity head a = retirementSlot capacity head b)
    : a = b := by
  unfold retirementSlot at same
  split at same <;> split at same <;> omega

theorem retirement_queue_push (queue : NativeRetireQueue) (entries : List U32)
    (view : RetirementQueueView queue entries) (link : U32)
    (room
      : queue.len.val = queue.slots.val.length
        → 2 * queue.slots.val.length + 1 ≤ Usize.max)
    : WP.spec (CcfKv.retire_queue.RetireQueue.push_back queue link)
        (fun after => RetirementQueueView after (entries ++ [link])) := by
  unfold CcfKv.retire_queue.RetireQueue.push_back
  apply WP.spec_bind (Pₘ := fun prepared : NativeRetireQueue =>
    RetirementQueueView prepared entries ∧ prepared.len.val < prepared.slots.val.length)
  · have size : (alloc.vec.Vec.len queue.slots).val = queue.slots.val.length :=
      alloc.vec.Vec.len_val queue.slots
    by_cases full : queue.len = alloc.vec.Vec.len queue.slots
    · rw [ite_eq_left full]
      exact retirement_grow queue entries view (room (by rw [full, size]))
    · rw [ite_eq_right full, WP.spec_ok]
      have notFull : queue.len.val ≠ queue.slots.val.length := fun eq =>
        full (UScalar.eq_of_val_eq (eq.trans size.symm))
      have len := view.size
      have bound := view.capacity
      exact ⟨view, by omega⟩
  · intro prepared ⟨valid, available⟩
    have len := valid.size
    have head : prepared.head.val < prepared.slots.val.length := valid.wrapped (by omega)
    apply WP.spec_bind (retirement_slot_matches prepared prepared.len valid.head)
    intro index computed
    have inside : index.val < prepared.slots.val.length := by
      rw [computed]
      exact retirement_slot_bound head (by omega)
    rw [alloc.vec.Vec.index_mut_slice_index]
    apply WP.spec_bind (alloc.vec.Vec.index_mut_usize_spec prepared.slots index inside)
    rintro ⟨_, back⟩ ⟨_, update⟩
    change WP.spec (do
      let n ← prepared.len + 1#usize
      Result.ok {prepared with slots := back link, len := n}) _
    have one : (1#usize : Usize).val = 1 := rfl
    have limit := alloc.vec.Vec.len_ineq prepared.slots
    apply WP.spec_bind (Usize.add_spec (x := prepared.len) (y := 1#usize) (by omega))
    intro n newLen
    have written : (back link).val = prepared.slots.val.set index.val link := by
      rw [update]
      exact alloc.vec.Vec.set_val_eq _ _ _
    have size : (back link).val.length = prepared.slots.val.length := by simp [written]
    rw [WP.spec_ok]
    refine ⟨?_, ?_, by simpa [size] using valid.head, ?_, ?_⟩
    · change n.val = (entries ++ [link]).length
      simp only [List.length_append, List.length_singleton]
      omega
    · change (entries ++ [link]).length ≤ (back link).val.length
      simp only [size, List.length_append, List.length_singleton]
      omega
    · simpa [size] using valid.wrapped
    · intro j hj
      change (back link).val[retirementSlot (back link).val.length prepared.head.val j]? =
        (entries ++ [link])[j]?
      rw [size, written]
      by_cases prior : j < entries.length
      · have different : index.val ≠ retirementSlot prepared.slots.val.length prepared.head.val j := by
          rw [computed]
          intro same
          have eq := retirement_slot_injective head available
            (show j < prepared.slots.val.length by omega) same
          omega
        rw [List.getElem?_set_ne different, List.getElem?_append_left prior]
        exact valid.entry j prior
      · change j < (entries ++ [link]).length at hj
        have last : j = entries.length := by simp only [List.length_append, List.length_singleton] at hj; omega
        rw [last, ← len, ← computed, List.getElem?_set_self inside, len,
          List.getElem?_append_right (Nat.le_refl _), Nat.sub_self]
        rfl

/-- Dropping an owner updates the count and appends exactly on the transition to zero. -/
theorem release_owner_schedules (count : U32) (queue : NativeRetireQueue)
    (link : U32) (owners entries : List U32)
    (exactCount : count.val = (link :: owners).count link)
    (view : RetirementQueueView queue entries)
    (room
      : owners.count link = 0
        → queue.len.val = queue.slots.val.length
        → 2 * queue.slots.val.length + 1 ≤ Usize.max)
    : WP.spec (CcfKv.retire_queue.release_owner count queue link)
        (fun (next, after) =>
          next.val = owners.count link
          ∧ RetirementQueueView after
              (if owners.count link = 0 then entries ++ [link] else entries)) := by
  unfold CcfKv.retire_queue.release_owner
  apply WP.spec_bind (release_reference_matches count link owners exactCount)
  rintro ⟨last, next⟩ ⟨test, correct⟩
  change last = decide (owners.count link = 0) at test
  change next.val = owners.count link at correct
  subst last
  by_cases zero : owners.count link = 0
  · simp only [zero, decide_true, ite_true]
    apply WP.spec_bind (retirement_queue_push queue entries view link (room zero))
    intro after valid
    rw [WP.spec_ok]
    exact ⟨by simpa only [zero] using correct, valid⟩
  · simp [zero, correct, view]

/-- A tick may schedule more work. The budget counts processed slots, not the
change in queue length. -/
def retirementSchedule {S : Type} (tick : S → Option S) : Nat → S → Nat × S
  | 0, state => (0, state)
  | fuel + 1, state =>
      match tick state with
      | none => (0, state)
      | some next =>
          let rest := retirementSchedule tick fuel next
          (rest.1 + 1, rest.2)

/-- The extracted driver performs the exact bounded schedule for any worker
that refines one tick. This does not on its own establish a worker's accounting. -/
theorem retire_at_most_refines {T S : Type} (worker : CcfKv.retire_queue.RetireStep T)
    (initial : T) (project : T → S) (valid : T → Prop) (tick : S → Option S)
    (initialValid : valid initial) (budget : Usize)
    (step
      : ∀ current,
          valid current
          → WP.spec (worker.retire_one current)
              (fun (processed, next) =>
                valid next
                ∧ if processed then
                    tick (project current) = some (project next)
                  else
                    tick (project current) = none ∧ project next = project current))
    : WP.spec (CcfKv.retire_queue.retire_at_most worker initial budget)
        (fun (completed, after) =>
          valid after
          ∧ completed.val ≤ budget.val
          ∧ (completed.val, project after)
            = retirementSchedule tick budget.val (project initial)) := by
  let expected := retirementSchedule tick budget.val (project initial)
  unfold CcfKv.retire_queue.retire_at_most CcfKv.retire_queue.retire_at_most_loop
  apply loop.spec_decr_nat (fun (_, i) => budget.val - (i : Usize).val)
    (fun (current, i) =>
      valid current ∧ i.val ≤ budget.val
      ∧ let rest := retirementSchedule tick (budget.val - i.val) (project current)
        (i.val + rest.1, rest.2) = expected)
    _ _ _
  · rintro ⟨current, i⟩ ⟨ready, within, agrees⟩
    dsimp only at ready within agrees ⊢
    unfold CcfKv.retire_queue.retire_at_most_loop.body
    have one : (1#usize : Usize).val = 1 := rfl
    by_cases run : i < budget
    · have h : i.val < budget.val := run
      rw [ite_eq_left run]
      apply WP.spec_bind (step current ready)
      rintro ⟨processed, after⟩ ⟨afterValid, transition⟩
      have fuel : budget.val - i.val = (budget.val - (i.val + 1)).succ := by omega
      cases processed with
      | false =>
          change tick (project current) = none ∧ project after = project current at transition
          change WP.spec (Result.ok (ControlFlow.done (i, after))) _
          rw [WP.spec_ok]
          simp only [fuel, retirementSchedule, transition.1, Nat.add_zero] at agrees
          exact ⟨afterValid, within, by simpa only [transition.2] using agrees⟩
      | true =>
          change tick (project current) = some (project after) at transition
          change WP.spec (do
            let j ← i + 1#usize
            Result.ok (ControlFlow.cont (after, j))) _
          have capacity : budget.val ≤ Usize.max := by scalar_tac
          apply WP.spec_bind (Usize.add_spec (x := i) (y := 1#usize) (by omega))
          intro j count
          have next : j.val = i.val + 1 := by omega
          rw [WP.spec_ok]
          dsimp only
          refine ⟨⟨afterValid, by omega, ?_⟩, by omega⟩
          simp only [fuel, retirementSchedule, transition, ← Nat.add_assoc, ← next] at agrees
          rw [Nat.add_right_comm, ← next] at agrees
          exact agrees
    · have no : ¬ i.val < budget.val := run
      have ended : budget.val - i.val = 0 := by omega
      rw [ite_eq_right run, WP.spec_ok]
      exact ⟨ready, within, by simpa only [ended, retirementSchedule, Nat.add_zero] using agrees⟩
  · simp [initialValid, expected]

end KvRust
