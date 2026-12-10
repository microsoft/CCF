module

public import PqIdentity.Model

/-!
What each enabled action required and produced. Every invariant proof starts from these.
-/

@[expose] public section

namespace PqIdentity.Proofs

open Model

theorem ite_some {α : Type} {condition : Prop} [Decidable condition] {value result : α}
    (enabled : (if condition then some value else none) = some result)
    : condition ∧ result = value := by
  split at enabled
  · rename_i holds
    exact ⟨holds, (Option.some.inj enabled).symm⟩
  · cases enabled

theorem withCommitter_some {state next : State} {body : NodeId -> Option State}
    (enabled : withCommitter state body = some next)
    : ∃ primary voters,
        state.primary = some (primary, voters)
        ∧ CanSign state primary
        ∧ body primary = some next := by
  unfold withCommitter at enabled
  split at enabled
  · rename_i node voters found
    split at enabled
    · rename_i can
      exact ⟨node, voters, found, can, enabled⟩
    · cases enabled
  · cases enabled

theorem isActive_iff {phase : Phase}
    : phase.isActive = true ↔ ∃ key, phase = .active key := by
  cases phase <;> simp [Phase.isActive]

theorem elect_some {state next : State} {node : NodeId} {voters : List NodeId}
    (enabled : elect state node voters = some next)
    : node ∈ voters
      ∧ voters.Nodup
      ∧ (∀ voter ∈ voters,
          (voter ∈ state.trusted ∨ voter ∈ state.retiring)
          ∧ voter ∉ state.crashed
          ∧ voter ∉ state.unstarted)
      ∧ state.trusted.length < 2 * configurationVotes state.trusted voters
      ∧ next = { state with primary := some (node, voters) } := by
  obtain ⟨⟨member, nodup, live, majority⟩, rfl⟩ := ite_some enabled
  exact ⟨member, nodup, live, majority, rfl⟩

theorem crash_some {state next : State} {node : NodeId}
    (enabled : crash state node = some next)
    : next
      = {
        state with
          crashed := node :: state.crashed
          holders := state.holders.filter (· != node)
      } :=
  (Option.some.inj enabled).symm

theorem trust_some {state next : State} {node : NodeId}
    (enabled : trust state node = some next)
    : ∃ primary voters,
        state.primary = some (primary, voters)
        ∧ CanSign state primary
        ∧ node ∉ state.trusted
        ∧ Entry.trust node ∉ state.ledger
        ∧ next
          = {
            state with
              trusted := node :: state.trusted
              unstarted := node :: state.unstarted
              ledger := state.ledger ++ [.trust node]
          } := by
  obtain ⟨primary, voters, found, can, body⟩ := withCommitter_some enabled
  obtain ⟨⟨absent, fresh⟩, rfl⟩ := ite_some body
  exact ⟨primary, voters, found, can, absent, fresh, rfl⟩

theorem start_some {state next : State} {node : NodeId}
    (enabled : start state node = some next)
    : node ∈ state.unstarted
      ∧ node ∉ state.crashed
      ∧ (state.phase = .idle ∨ node ∈ state.holders)
      ∧ next = { state with unstarted := state.unstarted.filter (· != node) } := by
  obtain ⟨⟨unstarted, live, holds⟩, rfl⟩ := ite_some enabled
  exact ⟨unstarted, live, holds, rfl⟩

theorem retire_some {state next : State} {node : NodeId}
    (enabled : retire state node = some next)
    : ∃ primary voters,
        state.primary = some (primary, voters)
        ∧ CanSign state primary
        ∧ node ∈ state.trusted
        ∧ next
          = {
            state with
              trusted := state.trusted.filter (· != node)
              retiring := node :: state.retiring
              ledger := state.ledger ++ [.retire node]
          } := by
  obtain ⟨primary, voters, found, can, body⟩ := withCommitter_some enabled
  obtain ⟨member, rfl⟩ := ite_some body
  exact ⟨primary, voters, found, can, member, rfl⟩

theorem completeRetirement_some {state next : State} {node : NodeId}
    (enabled : completeRetirement state node = some next)
    : ∃ primary voters,
        state.primary = some (primary, voters)
        ∧ CanSign state primary
        ∧ node ∈ state.retiring
        ∧ next
          = {
            state with
              retiring := state.retiring.filter (· != node)
              ledger := state.ledger ++ [.retirementCommitted node]
          } := by
  obtain ⟨primary, voters, found, can, body⟩ := withCommitter_some enabled
  obtain ⟨member, rfl⟩ := ite_some body
  exact ⟨primary, voters, found, can, member, rfl⟩

theorem revoke_some {state next : State} {node : NodeId}
    (enabled : revoke state node = some next)
    : ∃ primary voters,
        state.primary = some (primary, voters)
        ∧ CanSign state primary
        ∧ node ∉ state.revoked
        ∧ next
          = {
            state with
              revoked := node :: state.revoked
              ledger := state.ledger ++ [.revoke node]
          } := by
  obtain ⟨primary, voters, found, can, body⟩ := withCommitter_some enabled
  obtain ⟨absent, rfl⟩ := ite_some body
  exact ⟨primary, voters, found, can, absent, rfl⟩

theorem propose_some {state next : State} (enabled : propose state = some next)
    : ∃ primary voters,
        state.primary = some (primary, voters)
        ∧ CanSign state primary
        ∧ state.phase = .idle
        ∧ next
          = {
            state with
              phase := .distributing state.nextKey
              nextKey := state.nextKey + 1
              holders := [primary]
              expired := []
              ledger := state.ledger ++ [.commitment state.nextKey primary]
          } := by
  obtain ⟨primary, voters, found, can, body⟩ := withCommitter_some enabled
  obtain ⟨idle, rfl⟩ := ite_some body
  exact ⟨primary, voters, found, can, idle, rfl⟩

theorem send_some {state next : State} {source target : NodeId} {group : Group}
    (enabled : send state source target group = some next)
    : ∃ key,
        state.phase.key? = some key
        ∧ source ∈ state.holders
        ∧ source ∈ state.trusted
        ∧ target ∈ state.trusted
        ∧ target ∉ state.revoked
        ∧ group = .hybrid
        ∧ next = { state with wire := state.wire ++ [⟨source, target, key, group⟩] } := by
  unfold send at enabled
  split at enabled
  · rename_i key current
    obtain ⟨⟨holder, member, trusted, attested, hybrid⟩, rfl⟩ := ite_some enabled
    exact ⟨key, current, holder, member, trusted, attested, hybrid, rfl⟩
  · cases enabled

theorem deliver_some {state next : State} {transfer : Transfer}
    (enabled : deliver state transfer = some next)
    : transfer ∈ state.wire
      ∧ state.phase.key? = some transfer.key
      ∧ transfer.group = .hybrid
      ∧ transfer.source ∈ state.trusted
      ∧ transfer.target ∉ state.crashed
      ∧ transfer.target ∉ state.holders
      ∧ next = { state with holders := transfer.target :: state.holders } := by
  obtain ⟨⟨sent, current, hybrid, member, live, absent⟩, rfl⟩ := ite_some enabled
  exact ⟨sent, current, hybrid, member, live, absent, rfl⟩

theorem timeout_some {state next : State} {node : NodeId}
    (enabled : timeout state node = some next)
    : ∃ key,
        state.phase = .distributing key
        ∧ (node ∈ state.trusted ∨ node ∈ state.retiring)
        ∧ node ∉ state.unstarted
        ∧ node ∉ state.crashed
        ∧ node ∉ state.expired
        ∧ ((node ∈ state.holders ∧ next = { state with expired := node :: state.expired })
            ∨ (node ∉ state.holders
                ∧ next = { state with crashed := node :: state.crashed })) := by
  unfold timeout at enabled
  split at enabled
  · rename_i key current
    obtain ⟨⟨member, started, live, fresh⟩, outcome⟩ := ite_some enabled
    refine ⟨key, current, member, started, live, fresh, ?_⟩
    by_cases held : node ∈ state.holders
    · exact Or.inl ⟨held, by rw [outcome]; simp [held]⟩
    · exact Or.inr ⟨held, by rw [outcome]; simp [held]⟩
  · cases enabled

theorem activate_some {state next : State} (enabled : activate state = some next)
    : ∃ primary voters key,
        state.primary = some (primary, voters)
        ∧ CanSign state primary
        ∧ state.phase = .distributing key
        ∧ primary ∈ state.expired
        ∧ primary ∈ state.holders
        ∧ next
          = {
            state with
              phase := .active key
              ledger := state.ledger ++ [.activation key]
          } := by
  obtain ⟨primary, voters, found, can, body⟩ := withCommitter_some enabled
  split at body
  · rename_i key current
    obtain ⟨⟨expired, holder⟩, rfl⟩ := ite_some body
    exact ⟨primary, voters, key, found, can, current, expired, holder, rfl⟩
  · cases body

theorem abandon_some {state next : State} (enabled : abandon state = some next)
    : ∃ primary voters key,
        state.primary = some (primary, voters)
        ∧ CanSign state primary
        ∧ state.phase = .distributing key
        ∧ next
          = {
            state with
              phase := .idle
              holders := []
              expired := []
              ledger := state.ledger ++ [.abandon key]
          } := by
  obtain ⟨primary, voters, found, can, body⟩ := withCommitter_some enabled
  split at body
  · rename_i key current
    exact ⟨primary, voters, key, found, can, current, (Option.some.inj body).symm⟩
  · cases body

theorem sign_some {state next : State} (enabled : sign state = some next)
    : ∃ primary voters,
        state.primary = some (primary, voters)
        ∧ CanSign state primary
        ∧ next
          = {
            state with
              ledger :=
                state.ledger
                ++ [.signature (if state.phase.isActive then state.phase.key? else none)]
          } := by
  obtain ⟨primary, voters, found, can, body⟩ := withCommitter_some enabled
  exact ⟨primary, voters, found, can, (Option.some.inj body).symm⟩

theorem shutDown_some {state next : State} {node : NodeId}
    (enabled : shutDown state node = some next)
    : state.phase.isActive = true
      ∧ (node ∈ state.trusted ∨ node ∈ state.retiring)
      ∧ node ∉ state.unstarted
      ∧ node ∉ state.crashed
      ∧ node ∉ state.holders
      ∧ next = { state with crashed := node :: state.crashed } := by
  obtain ⟨⟨active, member, started, live, keyless⟩, rfl⟩ := ite_some enabled
  exact ⟨active, member, started, live, keyless, rfl⟩

end PqIdentity.Proofs
