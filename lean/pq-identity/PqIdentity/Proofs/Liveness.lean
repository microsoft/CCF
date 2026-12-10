module

public import PqIdentity.Model
public import CCF.Execution
public import PqIdentity.Properties.Rollout

import PqIdentity.Proofs.Timer

@[expose] public section

namespace PqIdentity.Proofs

open Model Properties
open Model.Node (Effects NodeState)

private theorem activation_append_enabled (self : NodeID) (ns : NodeState)
    (slot : Nat) (key : KeyId)
    (running : ns.lifecycle = .running) (primary : ns.consensus.role = .primary)
    (notRetired : ¬ ns.consensus.isRetiredCommitted self)
    : (Node.appendRolloutTx self ns (rolloutReqId slot) (.activation key)).isSome
      = true := by
  have odd : isRolloutReqId (rolloutReqId slot) = true := by
    apply beq_iff_eq.mpr
    change (2 * slot + 1) % 2 = 1
    omega
  have emptyMetadata : ¬ (∅ : CCF.Finset NodeID).Nonempty := by decide
  simp [Node.appendRolloutTx, Node.runLocalConsensus, Consensus.Model.Node.step,
    Consensus.Model.Node.act, Consensus.Model.Node.appendBatch,
    Consensus.Model.Node.appendEntry, Consensus.Model.Node.EntryContent.isSignature,
    Consensus.Model.Node.EntryContent.metadata, Consensus.Model.Node.advanceCommit,
    odd, running, primary, notRetired, emptyMetadata, guard, Bind.bind, pure, StateT.run,
    StateT.bind, StateT.pure]
  split <;> try rfl
  split <;> try rfl
  unfold Consensus.Model.Node.nominateSuccessor
  simp [guard, Bind.bind, pure, StateT.bind, StateT.pure]
  generalize Consensus.Model.Node.findSuccessor _ _ _ = successor
  cases successor <;> rfl

private theorem settled_views {state : State} {node : NodeID} {ns : NodeState}
    (found : nodeState state node = some ns)
    (commit : ns.consensus.commitIndex = ns.consensus.log.length)
    : committedView state node = speculativeView state node := by
  rw [committedView_found found, speculativeView_found found]
  simp [Node.NodeState.committedView, Node.NodeState.speculativeView,
    Consensus.Model.Node.NodeState.committedLog, commit]

theorem rollout_end_state_is_pq_service
    : ∀ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state : State) (primary : NodeID),
        state ∈ behaviour
        -> Settled state primary
        -> Quiescent state
        -> (committedView state primary).phase ≠ .idle
        -> ∃ key,
            (committedView state primary).phase = .active key
            ∧ ∀ node ns,
                nodeState state node = some ns
                -> ns.lifecycle = .running
                -> key ∈ ns.heldKeys
                    ∧ ns.signingIdentity = .joint key
                    ∧ ns.servingIdentity = .joint key := by
  intro config behaviour state primary member settled quiet notIdle
  obtain ⟨ps, found, running, role, retired, trusted, logs⟩ := settled
  have views := settled_views found (logs primary ps found running).2
  have pcommitted := committedView_found found
  have pspec := speculativeView_found found
  cases phase : (committedView state primary).phase with
  | idle => exact (notIdle phase).elim
  | distributing key =>
      have localPhase : (ps.committedView state.rolloutTxs).phase = .distributing key :=
        pcommitted ▸ phase
      have localSpec : (ps.speculativeView state.rolloutTxs).phase = .distributing key :=
        pspec ▸ views ▸ phase
      have localTrusted : primary ∈ (ps.speculativeView state.rolloutTxs).trusted :=
        pspec ▸ trusted
      cases timer : ps.rolloutTimer with
      | idle =>
          have h : Node.step state.rolloutTxs primary ps .startRolloutTimer =
              some ({ ps with rolloutTimer := .armed }, {}) := by
            simp [Node.step, Node.startRolloutTimer, localPhase, running, timer,
              guard, Bind.bind, pure]
          exact (Option.some_ne_none _
                  ((stepNode_enabled found h).symm.trans (quiet primary).1)).elim
      | armed =>
          by_cases held : key ∈ ps.heldKeys
          · have h : Node.step state.rolloutTxs primary ps .rolloutTimeout =
                some ({ ps with rolloutTimer := .expired }, {}) := by
              simp [Node.step, Node.rolloutTimeout, localPhase, running, timer, held,
                guard, Bind.bind, pure]
            have disabled := (quiet primary).2.1
            exact (Option.some_ne_none _ ((stepNode_enabled found h).symm.trans disabled)).elim
          · have h : Node.step state.rolloutTxs primary ps .rolloutTimeout =
                some (Node.shutdown ps, {}) := by
              simp [Node.step, Node.rolloutTimeout, localPhase, running, timer, held,
                guard, Bind.bind, pure]
            have disabled := (quiet primary).2.1
            exact (Option.some_ne_none _ ((stepNode_enabled found h).symm.trans disabled)).elim
      | expired =>
          have held := expired_timer_holds_key (behaviour.reachable member) found timer phase
          obtain ⟨⟨after, effects⟩, appended⟩ := Option.isSome_iff_exists.mp
            (activation_append_enabled primary ps _ key running role retired)
          have h : Node.step state.rolloutTxs primary ps
              (.writeActivation (rolloutReqId state.rolloutTxs.length)) =
              some (after, effects) := by
            simpa [Node.step, Node.writeActivation, localPhase, timer, held, role,
              localSpec, localTrusted, guard, Bind.bind, pure]
              using appended
          exact (Option.some_ne_none _
            ((stepNode_enabled found h).symm.trans (quiet primary).2.2.1)).elim
  | active key =>
      refine ⟨key, rfl, ?_⟩
      intro node ns nsFound nsRunning
      obtain ⟨log, commit⟩ := logs node ns nsFound nsRunning
      have nsSpec : ns.speculativeView state.rolloutTxs = ps.speculativeView state.rolloutTxs :=
        congrArg (viewOfLog state.rolloutTxs) log
      have nsCommit : ns.committedView state.rolloutTxs = ns.speculativeView state.rolloutTxs :=
        (committedView_found nsFound).symm.trans
          ((settled_views nsFound commit).trans (speculativeView_found nsFound))
      have nsActive : (ns.committedView state.rolloutTxs).phase = .active key := by
        rw [nsCommit, nsSpec, ← pspec, ← views, phase]
      have held : key ∈ ns.heldKeys := by
        by_cases present : key ∈ ns.heldKeys
        · exact present
        · have h : Node.step state.rolloutTxs node ns .applyCommittedActivation =
              some (Node.shutdown ns, {}) := by
            simp [Node.step, Node.applyCommittedActivation, nsActive, nsRunning, present,
              guard, Bind.bind, pure]
          exact (Option.some_ne_none _
            ((stepNode_enabled nsFound h).symm.trans (quiet node).2.2.2.2)).elim
      have serving : ns.servingIdentity = .joint key := by
        by_cases identity : ns.servingIdentity = .joint key
        · exact identity
        · have h : Node.step state.rolloutTxs node ns .applyCommittedActivation =
              some ({ ns with servingIdentity := .joint key }, {}) := by
            simp [Node.step, Node.applyCommittedActivation, nsActive, nsRunning, held, identity,
              guard, Bind.bind, pure]
          exact (Option.some_ne_none _
            ((stepNode_enabled nsFound h).symm.trans (quiet node).2.2.2.2)).elim
      have ledger : ledgerIdentity state.rolloutTxs ns.consensus.log = .joint key := by
        rw [nsCommit] at nsActive
        exact congrArg Identity.ofPhase nsActive
      refine ⟨held, ?_, serving⟩
      by_cases identity : ns.signingIdentity = .joint key
      · exact identity
      · have h : Node.step state.rolloutTxs node ns .updateSigningIdentity =
            some ({ ns with signingIdentity := .joint key }, {}) := by
          simp [Node.step, Node.updateSigningIdentity, nsRunning, ledger, Ne.symm identity, held,
            guard, Bind.bind, pure]
        exact (Option.some_ne_none _
          ((stepNode_enabled nsFound h).symm.trans (quiet node).2.2.2.1)).elim

end PqIdentity.Proofs
