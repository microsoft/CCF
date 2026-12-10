module

public import PqIdentity.Model
public import CCF.Execution
public import PqIdentity.Properties.Rollout

import PqIdentity.Proofs.Steps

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

theorem rollout_end_state_is_pq_service_or_waits
    : ∀ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state : State) (primary : NodeID),
        state ∈ behaviour
        -> Settled state primary
        -> Quiescent state
        -> (committedView state primary).phase ≠ .idle
        -> ∃ key,
            ((committedView state primary).phase = .active key
              ∧ ∀ node ns,
                  nodeState state node = some ns
                  -> ns.lifecycle = .running
                  -> key ∈ ns.heldKeys
                      ∧ ns.signingIdentity = .joint key
                      ∧ ns.servingIdentity = .joint key)
            ∨ ((committedView state primary).phase = .distributing key
                ∧ ∃ node ∈ (committedView state primary).trusted,
                    nodeLifecycle state node ≠ some .running
                    ∨ key ∉ nodeHeldKeys state node) := by
  intro config behaviour state primary member settled quiet notIdle
  obtain ⟨ps, found, running, role, retired, trusted, logs⟩ := settled
  have views := settled_views found (logs primary ps found running).2
  have pcommitted := committedView_found found
  have pspec := speculativeView_found found
  have trustedEq
      : (committedView state primary).trusted
        = (ps.speculativeView state.rolloutTxs).trusted := by
    rw [views, pspec]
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
          have h : Node.step state.rolloutTxs primary ps .rolloutTimeout =
              some ({ ps with rolloutTimer := .expired }, {}) := by
            simp [Node.step, Node.rolloutTimeout, localPhase, running, timer,
              guard, Bind.bind, pure]
          exact (Option.some_ne_none _
                  ((stepNode_enabled found h).symm.trans (quiet primary).2.1)).elim
      | expired =>
          refine ⟨key, Or.inr ⟨rfl, ?_⟩⟩
          by_cases held : key ∈ ps.heldKeys
          · by_cases unanimous
                : ∀ node ∈ (ps.speculativeView state.rolloutTxs).trusted.sort,
                    node = primary ∨ (node, key) ∈ ps.reports
            · obtain ⟨⟨after, effects⟩, appended⟩ := Option.isSome_iff_exists.mp
                (activation_append_enabled primary ps _ key running role retired)
              have h : Node.step state.rolloutTxs primary ps
                  (.writeActivation (rolloutReqId state.rolloutTxs.length)) =
                  some (after, effects) := by
                simp only [Node.step, Node.writeActivation, localPhase]
                rw [show (guard
                      (ps.rolloutTimer = .expired
                        ∧ key ∈ ps.heldKeys
                        ∧ ps.consensus.role = .primary
                        ∧ (ps.speculativeView state.rolloutTxs).phase = .distributing key
                        ∧ primary ∈ (ps.speculativeView state.rolloutTxs).trusted
                        ∧ ∀ node ∈ (ps.speculativeView state.rolloutTxs).trusted.sort,
                            node = primary ∨ (node, key) ∈ ps.reports)
                      : Option Unit)
                    = pure () from
                  ite_eq_left ⟨timer, held, role, localSpec, localTrusted, unanimous⟩]
                exact appended
              exact (Option.some_ne_none _
                ((stepNode_enabled found h).symm.trans (quiet primary).2.2.1)).elim
            · have missing
                  : ∃ node,
                      node ∈ (ps.speculativeView state.rolloutTxs).trusted.sort
                      ∧ (node, key) ∉ ps.reports := by
                apply Classical.byContradiction
                intro none
                apply unanimous
                intro node inSort
                by_cases reported : (node, key) ∈ ps.reports
                · exact Or.inr reported
                · exact (none ⟨node, inSort, reported⟩).elim
              obtain ⟨node, inSort, silent⟩ := missing
              refine ⟨node, trustedEq ▸ CCF.Finset.mem_sort.mp inSort, ?_⟩
              cases look : nodeState state node with
              | none => exact Or.inl (by simp [nodeLifecycle, look])
              | some ns =>
                  by_cases nsRunning : ns.lifecycle = .running
                  · refine Or.inr ?_
                    intro nsHeld
                    have nsHeld : key ∈ ns.heldKeys := by
                      simpa [nodeHeldKeys, look] using nsHeld
                    obtain ⟨log, commit⟩ := logs node ns look nsRunning
                    have nsSpec
                        : ns.speculativeView state.rolloutTxs
                          = ps.speculativeView state.rolloutTxs :=
                      congrArg (viewOfLog state.rolloutTxs) log
                    have nsCommit
                        : ns.committedView state.rolloutTxs
                          = ns.speculativeView state.rolloutTxs :=
                      (committedView_found look).symm.trans
                        ((settled_views look commit).trans (speculativeView_found look))
                    have nsPhase
                        : (ns.committedView state.rolloutTxs).phase = .distributing key := by
                      rw [nsCommit, nsSpec, localSpec]
                    have told : Node.step state.rolloutTxs node ns .sendReport =
                        some (ns, { report := some key }) := by
                      simp [Node.step, Node.sendReport, nsPhase, nsRunning, nsHeld,
                        guard, Bind.bind, pure]
                    have recorded : Node.step state.rolloutTxs primary ps
                        (.receiveReport node key) =
                        some ({ ps with reports := (node, key) :: ps.reports }, {}) := by
                      simp [Node.step, Node.receiveReport, running, silent,
                        guard, Bind.bind, pure]
                    have enabled := report_enabled look told found recorded
                    rw [(quiet node).2.2.2.2.2 primary] at enabled
                    cases enabled
                  · exact Or.inl (by simpa [nodeLifecycle, look] using nsRunning)
          · exact ⟨primary, trustedEq ▸ localTrusted,
              Or.inr (by simpa [nodeHeldKeys, found] using held)⟩
  | active key =>
      refine ⟨key, Or.inl ⟨rfl, ?_⟩⟩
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
            ((stepNode_enabled nsFound h).symm.trans (quiet node).2.2.2.2.1)).elim
      have serving : ns.servingIdentity = .joint key := by
        by_cases identity : ns.servingIdentity = .joint key
        · exact identity
        · have h : Node.step state.rolloutTxs node ns .applyCommittedActivation =
              some ({ ns with servingIdentity := .joint key }, {}) := by
            simp [Node.step, Node.applyCommittedActivation, nsActive, nsRunning, held, identity,
              guard, Bind.bind, pure]
          exact (Option.some_ne_none _
            ((stepNode_enabled nsFound h).symm.trans (quiet node).2.2.2.2.1)).elim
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
