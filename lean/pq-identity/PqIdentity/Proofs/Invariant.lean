module

public import PqIdentity.Proofs.Steps

/-!
The inductive invariant behind every safety theorem, and its preservation by each action.
-/

@[expose] public section

namespace PqIdentity.Proofs

open Model

/-- Facts that hold in every reachable state. -/
structure Invariant (state : State) : Prop where
  wireHybrid : ∀ transfer ∈ state.wire, transfer.group = .hybrid
  wireTrusted : ∀ transfer ∈ state.wire, Entry.trust transfer.target ∈ state.ledger
  trustedLogged : ∀ node ∈ state.trusted, Entry.trust node ∈ state.ledger
  provenance
    : ∀ node ∈ state.holders,
        Entry.commitment node ∈ state.ledger
        ∨ ∃ transfer ∈ state.wire, transfer.target = node
  activationLogged : Entry.activation ∈ state.ledger -> state.phase = .active
  dualSigned
    : ∀ (first second : Nat) (dual : Bool),
        first < second
        -> state.ledger[first]? = some .activation
        -> state.ledger[second]? = some (.signature dual)
        -> dual = true
  reportedHold : ∀ node ∈ state.reported, node ∉ state.crashed -> node ∈ state.holders
  idleUnreported : state.phase = .idle -> state.reported = []
  activeHold
    : state.phase = .active
      -> ∀ node ∈ state.trusted,
          node ∉ state.unstarted -> node ∉ state.crashed -> node ∈ state.holders

theorem mem_append_singleton {entry added : Entry} {ledger : List Entry}
    (member : entry ∈ ledger ++ [added]) (distinct : entry ≠ added)
    : entry ∈ ledger := by
  rcases List.mem_append.mp member with old | new
  · exact old
  · exact absurd (List.mem_singleton.mp new) distinct

theorem getElem?_append_singleton {ledger : List Entry} {added found : Entry}
    {index : Nat} (present : (ledger ++ [added])[index]? = some found)
    : ledger[index]? = some found ∨ (index = ledger.length ∧ found = added) := by
  by_cases inside : index < ledger.length
  · rw [List.getElem?_append_left inside] at present
    exact Or.inl present
  · rw [List.getElem?_append_right (by omega)] at present
    have last : index - ledger.length = 0 := by
      apply Classical.byContradiction
      intro positive
      have beyond : [added][index - ledger.length]? = none := by
        apply List.getElem?_eq_none
        simp only [List.length_cons, List.length_nil]
        omega
      rw [beyond] at present
      cases present
    rw [last] at present
    exact Or.inr ⟨by omega, by simpa using present.symm⟩

theorem ordered_pair_append {ledger : List Entry} {added earlier later : Entry}
    {first second : Nat} (ordered : first < second)
    (firstPresent : (ledger ++ [added])[first]? = some earlier)
    (secondPresent : (ledger ++ [added])[second]? = some later)
    : ledger[first]? = some earlier ∧ (ledger[second]? = some later ∨ later = added) := by
  have firstInside : first < ledger.length := by
    rcases getElem?_append_singleton secondPresent with old | ⟨last, _⟩
    · obtain ⟨bound, _⟩ := List.getElem?_eq_some_iff.mp old
      omega
    · omega
  rw [List.getElem?_append_left firstInside] at firstPresent
  refine ⟨firstPresent, ?_⟩
  rcases getElem?_append_singleton secondPresent with old | ⟨_, same⟩
  · exact Or.inl old
  · exact Or.inr same

theorem dualSigned_append {ledger : List Entry} {entry : Entry}
    (old
      : ∀ (first second : Nat) (dual : Bool),
          first < second
          -> ledger[first]? = some .activation
          -> ledger[second]? = some (.signature dual)
          -> dual = true)
    (new : ∀ dual, entry = .signature dual -> Entry.activation ∈ ledger -> dual = true)
    : ∀ (first second : Nat) (dual : Bool),
        first < second
        -> (ledger ++ [entry])[first]? = some .activation
        -> (ledger ++ [entry])[second]? = some (.signature dual)
        -> dual = true := by
  intro first second dual ordered firstPresent secondPresent
  obtain ⟨activated, signed⟩ := ordered_pair_append ordered firstPresent secondPresent
  rcases signed with signed | same
  · exact old first second dual ordered activated signed
  · exact new dual same.symm (List.mem_of_getElem? activated)

theorem invariant_init {config : Config} : Invariant (initialState config) where
  wireHybrid := by simp [initialState]
  wireTrusted := by simp [initialState]
  trustedLogged := by
    intro node member
    exact List.mem_map.mpr ⟨node, member, rfl⟩
  provenance := by simp [initialState]
  activationLogged := by simp [initialState]
  dualSigned := by
    intro first second dual _ activated _
    have member := List.mem_of_getElem? activated
    simp [initialState] at member
  reportedHold := by simp [initialState]
  idleUnreported := by simp [initialState]
  activeHold := by simp [initialState]

theorem invariant_step {state next : State} {action : Action} (inv : Invariant state)
    (enabled : step state action = some next)
    : Invariant next := by
  cases action with
  | elect node voters =>
      obtain ⟨_, _, rfl⟩ := elect_some enabled
      exact {
        inv with
          reportedHold := by simp
          idleUnreported := fun _ => rfl
      }
  | crash node =>
      obtain rfl := crash_some enabled
      exact {
        inv with
          provenance :=
            fun holder held => inv.provenance holder (List.mem_filter.mp held).1
          reportedHold := by
            intro member inside live
            have ⟨distinct, alive⟩ : member ≠ node ∧ member ∉ state.crashed := by
              simpa using live
            exact List.mem_filter.mpr
              ⟨inv.reportedHold member inside alive, by simpa using distinct⟩
          activeHold := by
            intro active member inside started live
            have ⟨distinct, alive⟩ : member ≠ node ∧ member ∉ state.crashed := by
              simpa using live
            exact List.mem_filter.mpr
              ⟨inv.activeHold active member inside started alive, by simpa using distinct⟩
      }
  | trust node =>
      obtain ⟨_, _, _, _, _, rfl⟩ := trust_some enabled
      exact {
        inv with
          wireTrusted :=
            fun transfer sent => List.mem_append_left _ (inv.wireTrusted transfer sent)
          trustedLogged := by
            intro member inside
            rcases List.mem_cons.mp inside with rfl | old
            · simp
            · exact List.mem_append_left _ (inv.trustedLogged member old)
          provenance :=
            fun holder held =>
              (inv.provenance holder held).imp (List.mem_append_left _) id
          activationLogged :=
            fun logged => inv.activationLogged (mem_append_singleton logged (by simp))
          dualSigned := dualSigned_append inv.dualSigned (by simp)
          activeHold := by
            intro active member inside started live
            rcases List.mem_cons.mp inside with rfl | old
            · exact absurd List.mem_cons_self started
            · exact
                inv.activeHold active member old
                  (fun unstarted => started (List.mem_cons_of_mem _ unstarted)) live
      }
  | start node =>
      obtain ⟨_, _, holds, rfl⟩ := start_some enabled
      exact {
        inv with
          activeHold := by
            intro active member inside started live
            by_cases same : member = node
            · subst same
              rcases holds with idle | held
              · rw [active] at idle
                cases idle
              · exact held
            · exact
                inv.activeHold active member inside
                  (fun unstarted =>
                    started (List.mem_filter.mpr ⟨unstarted, by simpa using same⟩))
                  live
      }
  | retire node =>
      obtain ⟨_, _, _, _, rfl⟩ := retire_some enabled
      exact {
        inv with
          wireTrusted :=
            fun transfer sent => List.mem_append_left _ (inv.wireTrusted transfer sent)
          trustedLogged :=
            fun member inside =>
              List.mem_append_left _
                (inv.trustedLogged member (List.mem_filter.mp inside).1)
          provenance :=
            fun holder held =>
              (inv.provenance holder held).imp (List.mem_append_left _) id
          activationLogged :=
            fun logged => inv.activationLogged (mem_append_singleton logged (by simp))
          dualSigned := dualSigned_append inv.dualSigned (by simp)
          activeHold :=
            fun active member inside =>
              inv.activeHold active member (List.mem_filter.mp inside).1
      }
  | revoke node =>
      obtain ⟨_, _, _, _, rfl⟩ := revoke_some enabled
      exact {
        inv with
          wireTrusted :=
            fun transfer sent => List.mem_append_left _ (inv.wireTrusted transfer sent)
          trustedLogged :=
            fun member inside => List.mem_append_left _ (inv.trustedLogged member inside)
          provenance :=
            fun holder held =>
              (inv.provenance holder held).imp (List.mem_append_left _) id
          activationLogged :=
            fun logged => inv.activationLogged (mem_append_singleton logged (by simp))
          dualSigned := dualSigned_append inv.dualSigned (by simp)
      }
  | propose =>
      obtain ⟨primary, _, _, idle, rfl⟩ := propose_some enabled
      exact {
        wireHybrid := inv.wireHybrid
        wireTrusted :=
          fun transfer sent => List.mem_append_left _ (inv.wireTrusted transfer sent)
        trustedLogged :=
          fun member inside => List.mem_append_left _ (inv.trustedLogged member inside)
        provenance := by
          intro holder held
          obtain rfl := List.mem_singleton.mp held
          exact Or.inl (by simp)
        activationLogged := by
          intro logged
          have active := inv.activationLogged (mem_append_singleton logged (by simp))
          rw [idle] at active
          cases active
        dualSigned := dualSigned_append inv.dualSigned (by simp)
        reportedHold := by
          intro node inside
          rw [inv.idleUnreported idle] at inside
          cases inside
        idleUnreported := by
          intro stillIdle
          cases stillIdle
        activeHold := by
          intro active
          cases active
      }
  | send source target group =>
      obtain ⟨_, _, trusted, _, hybrid, rfl⟩ := send_some enabled
      exact {
        inv with
          wireHybrid := by
            intro transfer sent
            rcases List.mem_append.mp sent with old | new
            · exact inv.wireHybrid transfer old
            · obtain rfl := List.mem_singleton.mp new
              exact hybrid
          wireTrusted := by
            intro transfer sent
            rcases List.mem_append.mp sent with old | new
            · exact inv.wireTrusted transfer old
            · obtain rfl := List.mem_singleton.mp new
              exact inv.trustedLogged target trusted
          provenance :=
            fun holder held =>
              (inv.provenance holder held).imp id
                (fun ⟨transfer, sent, same⟩ =>
                  ⟨transfer, List.mem_append_left _ sent, same⟩)
      }
  | deliver transfer =>
      obtain ⟨sent, _, _, _, rfl⟩ := deliver_some enabled
      exact {
        inv with
          provenance := by
            intro holder held
            rcases List.mem_cons.mp held with rfl | old
            · exact Or.inr ⟨transfer, sent, rfl⟩
            · exact inv.provenance holder old
          reportedHold :=
            fun member inside live =>
              List.mem_cons_of_mem _ (inv.reportedHold member inside live)
          activeHold :=
            fun active member inside started live =>
              List.mem_cons_of_mem _ (inv.activeHold active member inside started live)
      }
  | timeout node =>
      obtain ⟨_, _, _, _, rfl⟩ := timeout_some enabled
      exact { inv with }
  | report node =>
      obtain ⟨distributing, held, rfl⟩ := report_some enabled
      exact {
        inv with
          reportedHold := by
            intro member inside live
            rcases List.mem_cons.mp inside with rfl | old
            · exact held
            · exact inv.reportedHold member old live
          idleUnreported := by
            intro idle
            rw [distributing] at idle
            cases idle
      }
  | activate =>
      obtain ⟨_, _, _, _, _, unanimous, rfl⟩ := activate_some enabled
      exact {
        wireHybrid := inv.wireHybrid
        wireTrusted :=
          fun transfer sent => List.mem_append_left _ (inv.wireTrusted transfer sent)
        trustedLogged :=
          fun member inside => List.mem_append_left _ (inv.trustedLogged member inside)
        provenance :=
          fun holder held => (inv.provenance holder held).imp (List.mem_append_left _) id
        activationLogged := fun _ => rfl
        dualSigned := dualSigned_append inv.dualSigned (by simp)
        reportedHold := inv.reportedHold
        idleUnreported := by
          intro idle
          cases idle
        activeHold :=
          fun _ member inside started live =>
            inv.reportedHold member (unanimous member inside started) live
      }
  | sign =>
      obtain ⟨_, _, _, rfl⟩ := sign_some enabled
      exact {
        inv with
          wireTrusted :=
            fun transfer sent => List.mem_append_left _ (inv.wireTrusted transfer sent)
          trustedLogged :=
            fun member inside => List.mem_append_left _ (inv.trustedLogged member inside)
          provenance :=
            fun holder held =>
              (inv.provenance holder held).imp (List.mem_append_left _) id
          activationLogged :=
            fun logged => inv.activationLogged (mem_append_singleton logged (by simp))
          dualSigned := by
            apply dualSigned_append inv.dualSigned
            intro dual same logged
            cases same
            exact decide_eq_true (inv.activationLogged logged)
      }

theorem invariant_reachable {config : Config} {state : State}
    (reachable : (transitionSystem config).Reachable state)
    : Invariant state := by
  induction reachable
    using @CCF.TransitionSystem.Reachable.rec (transitionSystem config) with
  | initial initialized =>
      obtain ⟨_, rfl⟩ := initialized
      exact invariant_init
  | step _ transition ih => exact invariant_step ih transition

end PqIdentity.Proofs
