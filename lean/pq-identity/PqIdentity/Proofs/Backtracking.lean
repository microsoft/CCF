module

public import PqIdentity.Model
public import PqIdentity.Proofs.FixedRun
public import CCF.Execution

import PqIdentity.Proofs.ActivationCustody
import all PqIdentity.Proofs.Election
import all PqIdentity.Proofs.Projection
import all PqIdentity.Proofs.Consensus.Replication
import all Consensus.Proofs.SafetyInvariant

@[expose] public section

namespace PqIdentity.Proofs

open Model
open Model.Node (NodeState Effects)
open Consensus.Model.Node hiding NodeID NodeState step
open Consensus.Proofs

private theorem empty_log {self source : NodeID}
    {before after : Consensus.Model.Node.NodeState} {r : AppendEntriesRequest}
    {output : CCF.Outputs NodeID Message Notification} (empty : r.entries = [])
    (ran
      : (Consensus.Model.Node.step (CCF.Capabilities.record self) self before
          (.receive source (.appendEntriesRequest r))).run
          {}
        = some (after, output))
    : after.log = before.log := by
  let observed := observeTerm before (.appendEntriesRequest r)
  have enough : r.term ≤ observed.currentTerm := by
    change r.term ≤ (updateTerm before r.term).currentTerm
    unfold updateTerm
    split
    · exact Nat.le_refl _
    · omega
  change (handleAppendEntriesRequest (CCF.Capabilities.record self) self source observed r).run
    {} = some (after, output) at ran
  obtain ⟨_, _, reply⟩ := Safety.aeReply self source observed r enough {} after output ran
  have old : observed.log = before.log := Concrete.observeTerm_log _ _
  rcases reply.2.2.2.2.2 with ⟨same, _⟩ | ⟨_, _, _, accepted, _⟩
  · exact same.trans old
  · simpa [Safety.acceptLog, Safety.conflictIndex, empty, old] using accepted

private theorem lift_empty_delivery {config : Config} {state : State}
    {env : Consensus.Model.Envelope} {after : Consensus.Model.State}
    (reach : (transitionSystem config).Reachable state)
    (running : nodeLifecycle state env.target = some .running)
    (empty : ∀ r, env.payload = .appendEntriesRequest r → r.entries = [])
    (ran
      : Consensus.Model.networkStep config.initialConfiguration state.toConsensusState
          (.deliver env)
        = some after)
    : ∃ next,
        step state (.consensus (.deliver env)) = some next
        ∧ next.toConsensusState = after
        ∧ ∀ node, nodeLifecycle next node = nodeLifecycle state node := by
  refine lift_consensus_delivery running (fun r key payload active => ?_) ran
  apply running_holds_activated_key reach running
  cases found : nodeState state env.target with
  | none => simp [nodeLifecycle, found] at running
  | some before =>
      have queued : state.consensusNetwork.contains env = true := by
        by_cases present : state.consensusNetwork.contains env = true
        · exact present
        have missing : env ∉ state.consensusNetwork :=
          fun h => present (List.contains_iff_mem.mpr h)
        simp [Consensus.Model.networkStep, CCF.MultiNodeTransitionSystem.next, State.toConsensusState,
          guard, missing, Bind.bind, pure, failure] at ran
      simp only [Consensus.Model.networkStep, CCF.MultiNodeTransitionSystem.next,
        Consensus.Model.protocol, show state.toConsensusState.network = state.consensusNetwork
          from rfl, queued, guard, Bind.bind, pure, ↓reduceIte, Option.bind_some,
        nodeState_toConsensus, found, Option.map_some, Option.bind_eq_some_iff] at ran
      obtain ⟨⟨cs, out⟩, raw, shape⟩ := ran
      rw [payload] at raw
      have same := empty_log (empty r payload) raw
      let updated := { before with consensus := cs }
      let effects : Effects := { outgoing := out.outgoing }
      let pending := { state with consensusNetwork :=
        CCF.MultiNodeTransitionSystem.removeOne env state.consensusNetwork }
      have eq
          : (pending.applyNodeStep env.target updated effects).toConsensusState
            = after := by
        rw [← Option.some.inj shape]
        simp only [State.applyNodeStep, State.updateNode, State.toConsensusState]
        congr 1
        exact projected_update_nodes state.nodes env.target updated
      rw [← eq, nodeState_toConsensus, nodeState_applyNodeStep_eq
        (state := pending) (by exact found)] at active
      rw [speculativeView_found found]
      simpa only [updated, Option.map_some, Option.getD_some, same,
        Node.NodeState.speculativeView]
        using active

private theorem probe_frame {state next : State} {p q : NodeID}
    {a : Consensus.Model.Action}
    (allowed : Recovery.BacktrackAction p q a)
    (ran : step state (.consensus a) = some next)
    : next.rolloutTxs = state.rolloutTxs
      ∧ ∀ n, n ≠ p → n ≠ q → nodeState next n = nodeState state n := by
  cases a with
  | «local» node input =>
      obtain ⟨_, _, _, _, taken, rfl⟩ := stepNode_map_eq_some ran
      simp only [Node.step] at taken
      obtain ⟨_, _, _, _, rfl⟩ := localConsensus_eq_some (consensus_eq_some taken).2
      refine ⟨unchanged_rolloutTxs rfl, ?_⟩
      cases input <;> simp only [Recovery.BacktrackAction] at allowed <;> try contradiction
      exact fun _ ne _ => nodeState_applyNodeStep_ne (allowed.1 ▸ ne)
  | deliver env =>
      simp only [step, Bind.bind, Option.bind_eq_some_iff, guard, pure, failure] at ran
      split at ran
      case isFalse => simp at ran
      obtain ⟨_, _, mapped⟩ := ran
      obtain ⟨_, _, _, _, taken, rfl⟩ := stepNode_map_eq_some mapped
      simp only [Node.step] at taken
      obtain ⟨_, _, _, _, rfl⟩ := localConsensus_eq_some (consensus_eq_some taken).2
      refine ⟨unchanged_rolloutTxs rfl, ?_⟩
      intro n np nq
      have ne : n ≠ env.target := fun eq =>
        allowed.1.elim (fun h => np (eq.trans h)) (fun h => nq (eq.trans h))
      exact nodeState_applyNodeStep_ne ne

private theorem lift_backtrack {config : Config} {state : State} {p q : NodeID}
    {actions : List Consensus.Model.Action} {before after : Consensus.Model.State}
    (reach : (transitionSystem config).Reachable state)
    (primary : nodeLifecycle state p = some .running)
    (peer : nodeLifecycle state q = some .running)
    (run
      : CCF.Execution.Run
          (Consensus.Model.transitionSystem config.initialConfiguration config.nodes)
          before actions after)
    (projected : state.toConsensusState = before)
    (allowed : ∀ a ∈ actions, Recovery.BacktrackAction p q a)
    : ∃ next,
        CCF.Execution.Run (transitionSystem config) state (actions.map .consensus) next
        ∧ next.toConsensusState = after
        ∧ (∀ node, nodeLifecycle next node = nodeLifecycle state node)
        ∧ next.rolloutTxs = state.rolloutTxs
        ∧ ∀ n, n ≠ p → n ≠ q → nodeState next n = nodeState state n := by
  induction actions generalizing state before with
  | nil => exact ⟨state, .nil _, projected.trans (run_nil_eq run), fun _ => rfl, rfl,
      fun _ _ _ => rfl⟩
  | cons action rest ih =>
      obtain ⟨middle, taken, tail⟩ := run_cons_inv run
      rw [← projected] at taken
      have permission := allowed action List.mem_cons_self
      have lifted : ∃ next, step state (.consensus action) = some next ∧
          next.toConsensusState = middle ∧
          ∀ n, nodeLifecycle next n = nodeLifecycle state n := by
        cases action with
        | «local» node input =>
            cases input <;> simp only [Recovery.BacktrackAction] at permission <;> try contradiction
            exact lift_external_consensus_step (config := config) (permission.1 ▸ primary)
              rfl taken
        | deliver env =>
            have alive : nodeLifecycle state env.target = some .running := by
              rcases permission.1 with eq | eq
              · rwa [eq]
              · rwa [eq]
            exact lift_empty_delivery reach alive permission.2 taken
      obtain ⟨mid, first, proj, life⟩ := lifted
      obtain ⟨store, other⟩ := probe_frame permission first
      obtain ⟨next, restRun, eq, frame, txs, preserved⟩ :=
        ih (.step (action := .consensus action) reach first)
          ((life p).trans primary) ((life q).trans peer) tail proj
          (fun a mem => allowed a (List.mem_cons_of_mem _ mem))
      exact ⟨
        next,
        .cons first restRun,
        eq,
        fun n => (frame n).trans (life n),
        txs.trans store,
        fun n np nq => (preserved n np nq).trans (other n np nq)
      ⟩

private theorem projected_lookup {config : Config} {state : State} {n : NodeID}
    {cs : Consensus.Model.Node.NodeState}
    (reach : (transitionSystem config).Reachable state)
    (mem : (n, cs) ∈ state.toConsensusState.nodes)
    : ∃ ns, nodeState state n = some ns ∧ ns.consensus = cs := by
  obtain ⟨⟨node, ns⟩, member, eq⟩ := List.mem_map.mp mem
  cases eq
  exact ⟨ns, found_of_member reach member, rfl⟩

/-- Empty probes and NACKs reach a common prefix without sending any key,
even when the primary's log contains an activation the peer would refuse. -/
theorem backtrack_live_peer {config : Config} {state : State} {p q : NodeID}
    {ps qs : NodeState}
    (reach : (transitionSystem config).Reachable state)
    (primary : nodeState state p = some ps) (peer : nodeState state q = some qs)
    (running : ps.lifecycle = .running) (alive : qs.lifecycle = .running)
    (role : ps.consensus.role = .primary) (retired : ¬ps.consensus.isRetiredCommitted p)
    (member : q ∈ ps.consensus.activeMembers.erase p)
    (reset : ps.consensus.matchIndex q = 0)
    (lo : qs.consensus.commitIndex ≤ ps.consensus.sentIndex q)
    (hi : ps.consensus.sentIndex q ≤ ps.consensus.log.length)
    (term
      : qs.consensus.currentTerm < ps.consensus.currentTerm
        ∨ (qs.consensus.currentTerm = ps.consensus.currentTerm
            ∧ qs.consensus.isNewFollower = true))
    (extendsPeer : qs.consensus.committedLog <+: ps.consensus.log)
    : ∃ actions final fp fq,
        FixedRun config state actions final
        ∧ nodeState final p = some fp
        ∧ nodeState final q = some fq
        ∧ fp.lifecycle = .running
        ∧ fq.lifecycle = .running
        ∧ final.rolloutTxs = state.rolloutTxs
        ∧ (∀ n, n ≠ p → n ≠ q → nodeState final n = nodeState state n)
        ∧ fp.consensus
          = {
            ps.consensus with
              sentIndex :=
                CCF.Function.update ps.consensus.sentIndex q (fp.consensus.sentIndex q)
          }
        ∧ fq.consensus.log = qs.consensus.log
        ∧ fq.consensus.commitIndex = qs.consensus.commitIndex
        ∧ (fq.consensus.currentTerm < ps.consensus.currentTerm
            ∨ (fq.consensus.currentTerm = ps.consensus.currentTerm
                ∧ fq.consensus.isNewFollower = true))
        ∧ fq.consensus.commitIndex ≤ fp.consensus.sentIndex q
        ∧ fp.consensus.sentIndex q ≤ ps.consensus.log.length
        ∧ ps.consensus.log.take (fp.consensus.sentIndex q) <+: fq.consensus.log := by
  have hp : (p, ps.consensus) ∈ state.toConsensusState.nodes :=
    List.mem_map_of_mem (nodeState_member primary)
  have hq : (q, qs.consensus) ∈ state.toConsensusState.nodes :=
    List.mem_map_of_mem (nodeState_member peer)
  obtain ⟨actions, last, cp, cq, trace, allowed, pm, qm, _, update, log, ci,
    term', low, high, matched⟩ :=
    Recovery.backtrack_peer (CCF.Finset.mem_erase.mp member).1 _ _ _ _
      (projected_reachable reach) hp hq role retired member rfl reset ⟨lo, hi⟩ term extendsPeer
  have lifeP : nodeLifecycle state p = some .running := by simp [nodeLifecycle, primary, running]
  have lifeQ : nodeLifecycle state q = some .running := by simp [nodeLifecycle, peer, alive]
  obtain ⟨final, run, projected, life, store, others⟩ := lift_backtrack reach lifeP lifeQ trace rfl allowed
  have reachable := Recovery.Run.reachable reach run
  rw [← projected] at pm qm
  obtain ⟨fp, atP, rfl⟩ := projected_lookup reachable pm
  obtain ⟨fq, atQ, rfl⟩ := projected_lookup reachable qm
  refine ⟨
    _,
    final,
    fp,
    fq,
    ⟨run, ?_⟩,
    atP,
    atQ,
    ?_,
    ?_,
    store,
    others,
    update,
    log,
    ci,
    term',
    low,
    high,
    ?_
  ⟩
  · intro a mem
    obtain ⟨x, member, rfl⟩ := List.mem_map.mp mem
    have ok := allowed x member
    cases x with
    | deliver => trivial
    | «local» n input =>
        cases input <;> simp only [Recovery.BacktrackAction] at ok <;> first | contradiction | trivial
  · simpa [nodeLifecycle, atP] using (life p).trans lifeP
  · simpa [nodeLifecycle, atQ] using (life q).trans lifeQ
  let _ : Consensus.Proofs.Config.InitialConfiguration := ⟨config.initialConfiguration⟩
  obtain ⟨_, exec⟩ := Safety.exec_of_reachable (projected_reachable reach)
  have good := Safety.good_of_exec exec
  let k := fp.consensus.sentIndex q
  have pLog : fp.consensus.log = ps.consensus.log := congrArg (·.log) update
  have bound : k ≤ qs.consensus.log.length := by rw [← log]; exact matched.1
  have terms : termAt ps.consensus.log k = termAt qs.consensus.log k := by
    rw [← pLog, ← log]
    exact matched.2.symm
  rw [log]
  rcases Nat.eq_zero_or_pos k with zero | pos
  · change ps.consensus.log.take k <+: _
    simp [zero]
  have agree := Safety.log_matching (fun h s ne => (good h s ne).anchor)
    (fun h s ne => (good h s ne).canon_mono) (node := p) (other := q)
    (first := ps.consensus) (second := qs.consensus)
    ⟨_, List.mem_cons_self, hp⟩ ⟨_, List.mem_cons_self, hq⟩ pos high bound terms
  rw [agree]
  exact List.take_prefix _ _

end PqIdentity.Proofs
