module

public import PqIdentity.Proofs.Steps

/-!
The inductive invariant behind every safety theorem, and its preservation by each action.
-/

@[expose] public section

namespace PqIdentity.Proofs

open Model

/-- A live, started node of the configuration that joined after the commitment of the
current key holds its private key. -/
def JoinersHold (ledger : List Entry) (current : Option KeyId)
    (trusted unstarted crashed holders : List NodeId)
    : Prop :=
  ∀ (first second : Nat) (key : KeyId) (generator node : NodeId),
    first < second
    -> ledger[first]? = some (.commitment key generator)
    -> ledger[second]? = some (.trust node)
    -> current = some key
    -> node ∈ trusted
    -> node ∉ unstarted
    -> node ∉ crashed
    -> node ∈ holders

/-- Facts that hold in every reachable state. -/
structure Invariant (state : State) : Prop where
  committedFresh
    : ∀ key generator,
        Entry.commitment key generator ∈ state.ledger -> key < state.nextKey
  joinersHold
    : JoinersHold state.ledger state.phase.key? state.trusted state.unstarted
        state.crashed state.holders
  wireHybrid : ∀ transfer ∈ state.wire, transfer.group = .hybrid
  wireTrusted : ∀ transfer ∈ state.wire, Entry.trust transfer.target ∈ state.ledger
  trustedLogged : ∀ node ∈ state.trusted, Entry.trust node ∈ state.ledger
  ackersHold : ∀ node ∈ state.acks, node ∉ state.crashed -> node ∈ state.holders
  provenance
    : ∀ node ∈ state.holders,
        ∀ key,
          state.phase.key? = some key
          -> Entry.commitment key node ∈ state.ledger
              ∨ ∃ transfer ∈ state.wire, transfer.target = node ∧ transfer.key = key
  currentFresh : ∀ key, state.phase.key? = some key -> key < state.nextKey
  abandonedStale
    : ∀ key,
        Entry.abandon key ∈ state.ledger
        -> key < state.nextKey ∧ state.phase.key? ≠ some key
  activationLogged
    : ∀ key retired,
        Entry.activation key retired ∈ state.ledger -> state.phase = .active key
  dualSigned
    : ∀ (first second : Nat) (key : KeyId) (retired : List NodeId) (pq : Option KeyId),
        first < second
        -> state.ledger[first]? = some (.activation key retired)
        -> state.ledger[second]? = some (.signature pq)
        -> pq = some key
  membersHold
    : state.phase.isActive = true
      -> ∀ node ∈ state.trusted,
          node ∉ state.unstarted -> node ∉ state.crashed -> node ∈ state.holders
  primaryQuorum
    : state.phase.isActive = true
      -> ∀ primary voters,
          state.primary = some (primary, voters)
          -> primary ∉ state.crashed
          -> primary ∉ state.holders
          -> primary ∈ state.retiring
              ∧ voters.Nodup
              ∧ (∀ voter ∈ voters,
                  (voter ∈ state.trusted ∨ voter ∈ state.retiring)
                  ∧ voter ∉ state.unstarted)
              ∧ state.trusted.length < 2 * configurationVotes state.trusted voters

theorem mem_append_singleton {entry added : Entry} {ledger : List Entry}
    (member : entry ∈ ledger ++ [added]) (distinct : entry ≠ added)
    : entry ∈ ledger := by
  rcases List.mem_append.mp member with old | new
  · exact old
  · exact absurd (List.mem_singleton.mp new) distinct

theorem dualSigned_append {ledger : List Entry} {entry : Entry}
    (old
      : ∀ (first second : Nat) (key : KeyId) (retired : List NodeId) (pq : Option KeyId),
          first < second
          -> ledger[first]? = some (.activation key retired)
          -> ledger[second]? = some (.signature pq)
          -> pq = some key)
    (new
      : ∀ pq,
          entry = .signature pq
          -> ∀ key retired, Entry.activation key retired ∈ ledger -> pq = some key)
    : ∀ (first second : Nat) (key : KeyId) (retired : List NodeId) (pq : Option KeyId),
        first < second
        -> (ledger ++ [entry])[first]? = some (.activation key retired)
        -> (ledger ++ [entry])[second]? = some (.signature pq)
        -> pq = some key := by
  intro first second key retired pq ordered activated signed
  by_cases inside : second < ledger.length
  · rw [List.getElem?_append_left (by omega)] at activated
    rw [List.getElem?_append_left inside] at signed
    exact old first second key retired pq ordered activated signed
  · rw [List.getElem?_append_right (by omega)] at signed
    have last : second - ledger.length = 0 := by
      apply Classical.byContradiction
      intro positive
      have beyond : [entry][second - ledger.length]? = none := by
        apply List.getElem?_eq_none
        simp only [List.length_cons, List.length_nil]
        omega
      rw [beyond] at signed
      cases signed
    rw [last] at signed
    have same : entry = .signature pq := by simpa using signed
    have firstInside : first < ledger.length := by omega
    rw [List.getElem?_append_left firstInside] at activated
    exact new pq same key retired (List.mem_of_getElem? activated)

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

theorem joinersHold_append {ledger : List Entry} {entry : Entry} {current : Option KeyId}
    {trusted unstarted crashed holders : List NodeId}
    (old : JoinersHold ledger current trusted unstarted crashed holders)
    (notTrust : ∀ node, Entry.trust node ≠ entry)
    : JoinersHold (ledger ++ [entry]) current trusted unstarted crashed holders := by
  intro first second key generator node ordered firstPresent secondPresent
  obtain ⟨committed, joined⟩ := ordered_pair_append ordered firstPresent secondPresent
  rcases joined with joined | same
  · exact old first second key generator node ordered committed joined
  · exact absurd same (notTrust node)

theorem joinersHold_subset {ledger : List Entry} {current : Option KeyId}
    {trusted smaller unstarted crashed holders : List NodeId}
    (old : JoinersHold ledger current trusted unstarted crashed holders)
    (subset : ∀ node ∈ smaller, node ∈ trusted)
    : JoinersHold ledger current smaller unstarted crashed holders :=
  fun first second key generator node ordered committed joined current inside =>
    old first second key generator node ordered committed joined current
      (subset node inside)

theorem invariant_init {config : Config} : Invariant (initialState config) where
  committedFresh := by simp [initialState]
  joinersHold := by
    intro first second key generator node _ committed
    have member := List.mem_of_getElem? committed
    simp [initialState] at member
  wireHybrid := by simp [initialState]
  wireTrusted := by simp [initialState]
  trustedLogged := by
    intro node member
    exact List.mem_map.mpr ⟨node, member, rfl⟩
  ackersHold := by simp [initialState]
  provenance := by simp [initialState]
  currentFresh := by simp [initialState, Phase.key?]
  abandonedStale := by simp [initialState]
  activationLogged := by simp [initialState]
  dualSigned := by
    intro first second key retired pq _ activated _
    have member := List.mem_of_getElem? activated
    simp [initialState] at member
  membersHold := by simp [initialState, Phase.isActive]
  primaryQuorum := by simp [initialState, Phase.isActive]

/-- A primary that can sign holds the key once the identity is active, so the premise of
`primaryQuorum` is contradictory after any transaction it commits. -/
theorem signer_holds {state : State} {primary : NodeId} {voters : List NodeId}
    (found : state.primary = some (primary, voters)) (can : CanSign state primary)
    (active : state.phase.isActive = true)
    : ∀ other otherVoters,
        state.primary = some (other, otherVoters) -> other ∈ state.holders := by
  intro other otherVoters same
  rw [found] at same
  cases same
  exact can.2.2 active

theorem invariant_step {state next : State} {action : Action} (inv : Invariant state)
    (enabled : step state action = some next)
    : Invariant next := by
  cases action with
  | elect node voters =>
      obtain ⟨member, nodup, live, majority, rfl⟩ := elect_some enabled
      exact {
        inv with
          primaryQuorum := by
            intro active primary chosen found _ keyless
            cases found
            obtain ⟨status, alive, started⟩ := live node member
            refine ⟨
              ?_,
              nodup,
              fun voter inside => ⟨(live voter inside).1, (live voter inside).2.2⟩,
              majority
            ⟩
            rcases status with inTrusted | inRetiring
            · exact absurd (inv.membersHold active node inTrusted started alive) keyless
            · exact inRetiring
      }
  | crash node =>
      obtain rfl := crash_some enabled
      exact {
        inv with
          joinersHold := by
            intro first second key generator member ordered committed joined current inTrusted
              started live
            have ⟨distinct, alive⟩ : member ≠ node ∧ member ∉ state.crashed := by
              simpa using live
            exact List.mem_filter.mpr
              ⟨
                inv.joinersHold first second key generator member ordered committed joined
                  current inTrusted started alive,
                by simpa using distinct
              ⟩
          ackersHold := by
            intro acker acked live
            have ⟨distinct, alive⟩ : acker ≠ node ∧ acker ∉ state.crashed := by
              simpa using live
            exact List.mem_filter.mpr
              ⟨inv.ackersHold acker acked alive, by simpa using distinct⟩
          provenance := by
            intro holder held
            exact inv.provenance holder (List.mem_filter.mp held).1
          membersHold := by
            intro active member inTrusted started live
            have ⟨distinct, alive⟩ : member ≠ node ∧ member ∉ state.crashed := by
              simpa using live
            exact List.mem_filter.mpr
              ⟨
                inv.membersHold active member inTrusted started alive,
                by simpa using distinct
              ⟩
          primaryQuorum := by
            intro active primary voters found live absent
            have ⟨distinct, alive⟩ : primary ≠ node ∧ primary ∉ state.crashed := by
              simpa using live
            apply inv.primaryQuorum active primary voters found alive
            intro held
            exact absent (List.mem_filter.mpr ⟨held, by simpa using distinct⟩)
      }
  | trust node =>
      obtain ⟨primary, voters, found, can, _, _, rfl⟩ := trust_some enabled
      exact {
        inv with
          committedFresh :=
            fun key generator logged =>
              inv.committedFresh key generator (mem_append_singleton logged (by simp))
          joinersHold := by
            intro first second key generator member ordered firstPresent secondPresent current
              inTrusted started live
            obtain ⟨committed, joined⟩ := ordered_pair_append ordered firstPresent secondPresent
            rcases joined with joined | same
            · rcases List.mem_cons.mp inTrusted with rfl | old
              · exact absurd List.mem_cons_self started
              · exact
                  inv.joinersHold first second key generator member ordered committed joined
                    current old (fun inside => started (List.mem_cons_of_mem _ inside)) live
            · obtain rfl : member = node := by simpa using same
              exact absurd List.mem_cons_self started
          wireTrusted :=
            fun transfer sent =>
              List.mem_append_left _ (inv.wireTrusted transfer sent)
          trustedLogged := by
            intro member inside
            rcases List.mem_cons.mp inside with rfl | old
            · simp
            · exact List.mem_append_left _ (inv.trustedLogged member old)
          provenance :=
            fun holder held key current =>
              (inv.provenance holder held key current).imp (List.mem_append_left _) id
          abandonedStale :=
            fun key logged =>
              inv.abandonedStale key (mem_append_singleton logged (by simp))
          activationLogged :=
            fun key retired logged =>
              inv.activationLogged key retired (mem_append_singleton logged (by simp))
          dualSigned := dualSigned_append inv.dualSigned (by simp)
          membersHold := by
            intro active member inTrusted started live
            rcases List.mem_cons.mp inTrusted with rfl | old
            · exact absurd List.mem_cons_self started
            · exact
                inv.membersHold active member old
                  (fun inside => started (List.mem_cons_of_mem _ inside)) live
          primaryQuorum := by
            intro active other otherVoters same _ absent
            exact absurd (signer_holds found can active other otherVoters same) absent
      }
  | start node =>
      obtain ⟨_, _, holds, rfl⟩ := start_some enabled
      exact {
        inv with
          joinersHold := by
            intro first second key generator member ordered committed joined current inTrusted
              started live
            by_cases same : member = node
            · subst same
              rcases holds with idle | held
              · rw [idle] at current
                simp [Phase.key?] at current
              · exact held
            · exact
                inv.joinersHold first second key generator member ordered committed joined
                  current inTrusted
                  (fun inside => started (List.mem_filter.mpr ⟨inside, by simpa using same⟩))
                  live
          membersHold := by
            intro active member inTrusted started live
            by_cases same : member = node
            · subst same
              rcases holds with idle | held
              · rw [idle] at active
                simp [Phase.isActive] at active
              · exact held
            · exact
                inv.membersHold active member inTrusted
                  (fun inside => started (List.mem_filter.mpr ⟨inside, by simpa using same⟩))
                  live
          primaryQuorum := by
            intro active primary voters found live absent
            obtain ⟨inRetiring, nodup, eligible, majority⟩ :=
              inv.primaryQuorum active primary voters found live absent
            exact ⟨
              inRetiring,
              nodup,
              fun voter inside =>
                ⟨
                  (eligible voter inside).1,
                  fun unstarted =>
                    (eligible voter inside).2 (List.mem_filter.mp unstarted).1
                ⟩,
              majority
            ⟩
      }
  | retire node =>
      obtain ⟨primary, voters, found, can, member, rfl⟩ := retire_some enabled
      exact {
        inv with
          committedFresh :=
            fun key generator logged =>
              inv.committedFresh key generator (mem_append_singleton logged (by simp))
          joinersHold :=
            joinersHold_append
              (joinersHold_subset inv.joinersHold
                fun _ inside => (List.mem_filter.mp inside).1)
              (by simp)
          wireTrusted :=
            fun transfer sent =>
              List.mem_append_left _ (inv.wireTrusted transfer sent)
          trustedLogged :=
            fun other inside =>
              List.mem_append_left _
                (inv.trustedLogged other (List.mem_filter.mp inside).1)
          provenance :=
            fun holder held key current =>
              (inv.provenance holder held key current).imp (List.mem_append_left _) id
          abandonedStale :=
            fun key logged =>
              inv.abandonedStale key (mem_append_singleton logged (by simp))
          activationLogged :=
            fun key retired logged =>
              inv.activationLogged key retired (mem_append_singleton logged (by simp))
          dualSigned := dualSigned_append inv.dualSigned (by simp)
          membersHold :=
            fun active other inTrusted started live =>
              inv.membersHold active other (List.mem_filter.mp inTrusted).1 started live
          primaryQuorum := by
            intro active other otherVoters same _ absent
            exact absurd (signer_holds found can active other otherVoters same) absent
      }
  | completeRetirement node =>
      obtain ⟨primary, voters, found, can, _, rfl⟩ := completeRetirement_some enabled
      exact {
        inv with
          committedFresh :=
            fun key generator logged =>
              inv.committedFresh key generator (mem_append_singleton logged (by simp))
          joinersHold := joinersHold_append inv.joinersHold (by simp)
          wireTrusted :=
            fun transfer sent =>
              List.mem_append_left _ (inv.wireTrusted transfer sent)
          trustedLogged :=
            fun other inside =>
              List.mem_append_left _ (inv.trustedLogged other inside)
          provenance :=
            fun holder held key current =>
              (inv.provenance holder held key current).imp (List.mem_append_left _) id
          abandonedStale :=
            fun key logged =>
              inv.abandonedStale key (mem_append_singleton logged (by simp))
          activationLogged :=
            fun key retired logged =>
              inv.activationLogged key retired (mem_append_singleton logged (by simp))
          dualSigned := dualSigned_append inv.dualSigned (by simp)
          primaryQuorum := by
            intro active other otherVoters same _ absent
            exact absurd (signer_holds found can active other otherVoters same) absent
      }
  | revoke node =>
      obtain ⟨primary, voters, found, can, _, rfl⟩ := revoke_some enabled
      exact {
        inv with
          committedFresh :=
            fun key generator logged =>
              inv.committedFresh key generator (mem_append_singleton logged (by simp))
          joinersHold := joinersHold_append inv.joinersHold (by simp)
          wireTrusted :=
            fun transfer sent =>
              List.mem_append_left _ (inv.wireTrusted transfer sent)
          trustedLogged :=
            fun member inside =>
              List.mem_append_left _ (inv.trustedLogged member inside)
          provenance :=
            fun holder held key current =>
              (inv.provenance holder held key current).imp (List.mem_append_left _) id
          abandonedStale :=
            fun key logged =>
              inv.abandonedStale key (mem_append_singleton logged (by simp))
          activationLogged :=
            fun key retired logged =>
              inv.activationLogged key retired (mem_append_singleton logged (by simp))
          dualSigned := dualSigned_append inv.dualSigned (by simp)
      }
  | propose =>
      obtain ⟨primary, voters, found, can, idle, rfl⟩ := propose_some enabled
      exact {
        committedFresh := by
          intro key generator logged
          rcases List.mem_append.mp logged with old | new
          · exact Nat.lt_succ_of_lt (inv.committedFresh key generator old)
          · obtain ⟨rfl, _⟩ : key = state.nextKey ∧ generator = primary := by simpa using new
            exact Nat.lt_succ_self _
        joinersHold := by
          intro first second key generator member ordered firstPresent secondPresent current
          obtain rfl : state.nextKey = key := by simpa [Phase.key?] using current
          rcases getElem?_append_singleton firstPresent with old | ⟨last, _⟩
          · exact
              absurd (inv.committedFresh _ generator (List.mem_of_getElem? old))
                (Nat.lt_irrefl _)
          · obtain ⟨bound, _⟩ := List.getElem?_eq_some_iff.mp secondPresent
            simp only [List.length_append, List.length_cons, List.length_nil] at bound
            omega
        wireHybrid := inv.wireHybrid
        wireTrusted :=
          fun transfer sent =>
            List.mem_append_left _ (inv.wireTrusted transfer sent)
        trustedLogged :=
          fun member inside =>
            List.mem_append_left _ (inv.trustedLogged member inside)
        ackersHold := by simp
        provenance := by
          intro holder held key current
          obtain rfl := List.mem_singleton.mp held
          obtain rfl : state.nextKey = key := by simpa [Phase.key?] using current
          exact Or.inl (by simp)
        currentFresh := by
          intro key current
          obtain rfl : state.nextKey = key := by simpa [Phase.key?] using current
          exact Nat.lt_succ_self _
        abandonedStale := by
          intro key logged
          have stale := (inv.abandonedStale key (mem_append_singleton logged (by simp))).1
          refine ⟨Nat.lt_succ_of_lt stale, ?_⟩
          intro same
          obtain rfl : state.nextKey = key := by simpa [Phase.key?] using same
          exact Nat.lt_irrefl _ stale
        activationLogged := by
          intro key retired logged
          have active :=
            inv.activationLogged key retired (mem_append_singleton logged (by simp))
          rw [idle] at active
          cases active
        dualSigned := dualSigned_append inv.dualSigned (by simp)
        membersHold := by simp [Phase.isActive]
        primaryQuorum := by simp [Phase.isActive]
      }
  | send source target group =>
      obtain ⟨key, current, _, _, trusted, _, hybrid, rfl⟩ := send_some enabled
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
          provenance := by
            intro holder held current
            intro currentKey
            rcases inv.provenance holder held current currentKey with committed | received
            · exact Or.inl committed
            · obtain ⟨transfer, sent, facts⟩ := received
              exact Or.inr ⟨transfer, List.mem_append_left _ sent, facts⟩
      }
  | deliver transfer =>
      obtain ⟨sent, current, _, _, _, _, rfl⟩ := deliver_some enabled
      exact {
        inv with
          joinersHold :=
            fun first second key generator member ordered committed joined current
                inTrusted started live =>
              List.mem_cons_of_mem _
                (inv.joinersHold first second key generator member ordered committed
                  joined current inTrusted started live)
          ackersHold :=
            fun acker acked live =>
              List.mem_cons_of_mem _ (inv.ackersHold acker acked live)
          provenance := by
            intro holder held key currentKey
            rcases List.mem_cons.mp held with rfl | old
            · rw [current] at currentKey
              cases currentKey
              exact Or.inr ⟨transfer, sent, rfl, rfl⟩
            · exact inv.provenance holder old key currentKey
          membersHold :=
            fun active member inTrusted started live =>
              List.mem_cons_of_mem _
                (inv.membersHold active member inTrusted started live)
          primaryQuorum := by
            intro active primary voters found live absent
            exact
              inv.primaryQuorum active primary voters found live
                (fun held => absent (List.mem_cons_of_mem _ held))
      }
  | ack node =>
      obtain ⟨primary, voters, key, found, can, _, holder, _, _, rfl⟩ := ack_some enabled
      exact {
        inv with
          committedFresh :=
            fun key generator logged =>
              inv.committedFresh key generator (mem_append_singleton logged (by simp))
          joinersHold := joinersHold_append inv.joinersHold (by simp)
          wireTrusted :=
            fun transfer sent =>
              List.mem_append_left _ (inv.wireTrusted transfer sent)
          trustedLogged :=
            fun member inside =>
              List.mem_append_left _ (inv.trustedLogged member inside)
          ackersHold := by
            intro acker acked live
            rcases List.mem_cons.mp acked with rfl | old
            · exact holder
            · exact inv.ackersHold acker old live
          provenance :=
            fun holder held key current =>
              (inv.provenance holder held key current).imp (List.mem_append_left _) id
          abandonedStale :=
            fun key logged =>
              inv.abandonedStale key (mem_append_singleton logged (by simp))
          activationLogged :=
            fun key retired logged =>
              inv.activationLogged key retired (mem_append_singleton logged (by simp))
          dualSigned := dualSigned_append inv.dualSigned (by simp)
      }
  | activate =>
      obtain ⟨primary, voters, key, found, can, distributing, holder, _, rfl⟩ :=
        activate_some enabled
      have sameKey : state.phase.key? = some key := by rw [distributing]; rfl
      exact {
        committedFresh :=
          fun current generator logged =>
            inv.committedFresh current generator (mem_append_singleton logged (by simp))
        joinersHold := by
          have old := inv.joinersHold
          rw [sameKey] at old
          exact joinersHold_append
            (joinersHold_subset old fun _ inside => (List.mem_filter.mp inside).1)
            (by simp)
        wireHybrid := inv.wireHybrid
        wireTrusted :=
          fun transfer sent =>
            List.mem_append_left _ (inv.wireTrusted transfer sent)
        trustedLogged :=
          fun member inside =>
            List.mem_append_left _
              (inv.trustedLogged member (List.mem_filter.mp inside).1)
        ackersHold := inv.ackersHold
        provenance := by
          intro member held current currentKey
          obtain rfl : key = current := by simpa [Phase.key?] using currentKey
          exact (inv.provenance member held key sameKey).imp (List.mem_append_left _) id
        currentFresh := by
          intro current currentKey
          obtain rfl : key = current := by simpa [Phase.key?] using currentKey
          exact inv.currentFresh key sameKey
        abandonedStale := by
          intro abandoned logged
          have stale := inv.abandonedStale abandoned (mem_append_singleton logged (by simp))
          rw [sameKey] at stale
          exact ⟨stale.1, by simpa [Phase.key?] using stale.2⟩
        activationLogged := by
          intro activated retired logged
          rcases List.mem_append.mp logged with old | new
          · have active := inv.activationLogged activated retired old
            rw [distributing] at active
            cases active
          · obtain ⟨rfl, _⟩ : activated = key ∧ retired = unacknowledged state := by
              simpa using new
            rfl
        dualSigned := dualSigned_append inv.dualSigned (by simp)
        membersHold := by
          intro _ member inTrusted _ live
          have acked : member ∈ state.acks := by simpa using (List.mem_filter.mp inTrusted).2
          exact inv.ackersHold member acked live
        primaryQuorum := by
          intro _ other otherVoters same _ absent
          rw [found] at same
          cases same
          exact absurd holder absent
      }
  | abandon =>
      obtain ⟨primary, voters, key, found, can, distributing, rfl⟩ := abandon_some enabled
      have sameKey : state.phase.key? = some key := by rw [distributing]; rfl
      exact {
        committedFresh :=
          fun current generator logged =>
            inv.committedFresh current generator (mem_append_singleton logged (by simp))
        joinersHold := by
          intro first second current generator member _ _ _ committed
          simp [Phase.key?] at committed
        wireHybrid := inv.wireHybrid
        wireTrusted :=
          fun transfer sent =>
            List.mem_append_left _ (inv.wireTrusted transfer sent)
        trustedLogged :=
          fun member inside =>
            List.mem_append_left _ (inv.trustedLogged member inside)
        ackersHold := by simp
        provenance := by simp
        currentFresh := by simp [Phase.key?]
        abandonedStale := by
          intro abandoned logged
          refine ⟨?_, by simp [Phase.key?]⟩
          rcases List.mem_append.mp logged with old | new
          · exact (inv.abandonedStale abandoned old).1
          · obtain rfl : abandoned = key := by simpa using new
            exact inv.currentFresh abandoned sameKey
        activationLogged := by
          intro activated retired logged
          have active :=
            inv.activationLogged activated retired (mem_append_singleton logged (by simp))
          rw [distributing] at active
          cases active
        dualSigned := dualSigned_append inv.dualSigned (by simp)
        membersHold := by simp [Phase.isActive]
        primaryQuorum := by simp [Phase.isActive]
      }
  | sign =>
      obtain ⟨primary, voters, found, can, rfl⟩ := sign_some enabled
      exact {
        inv with
          committedFresh :=
            fun key generator logged =>
              inv.committedFresh key generator (mem_append_singleton logged (by simp))
          joinersHold := joinersHold_append inv.joinersHold (by simp)
          wireTrusted :=
            fun transfer sent =>
              List.mem_append_left _ (inv.wireTrusted transfer sent)
          trustedLogged :=
            fun member inside =>
              List.mem_append_left _ (inv.trustedLogged member inside)
          provenance :=
            fun holder held key current =>
              (inv.provenance holder held key current).imp (List.mem_append_left _) id
          abandonedStale :=
            fun key logged =>
              inv.abandonedStale key (mem_append_singleton logged (by simp))
          activationLogged :=
            fun key retired logged =>
              inv.activationLogged key retired (mem_append_singleton logged (by simp))
          dualSigned := by
            apply dualSigned_append inv.dualSigned
            intro pq same key retired logged
            have active := inv.activationLogged key retired logged
            rw [active] at same
            simpa [Phase.isActive, Phase.key?] using same.symm
      }
  | stepDown =>
      obtain ⟨_, _, _, _, _, _, rfl⟩ := stepDown_some enabled
      exact {
        inv with
          primaryQuorum := by
            intro _ primary voters found
            cases found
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
