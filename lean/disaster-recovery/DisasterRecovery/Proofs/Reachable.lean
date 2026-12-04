module

public import DisasterRecovery.Proofs.Transactions

import all Init.Control.State

@[expose] public section

namespace DisasterRecovery.Proofs.Transactions

open CCF OCC Model.Local

/-- Each queued attempt was produced by its own program on a snapshot. -/
def Authentic (config : Config) (a : Attempt) : Prop :=
  ∃ snap : Store,
    (transaction config a.event).exec snap
    = {normal := a.normal, outputs := a.outputs, result := .ok ()}

/-- The local store and pending queue invariants. -/
def WellFormed (config : Config) (s : NodeState) : Prop :=
  (s.db.committed.map Prod.fst).Nodup ∧ ∀ a ∈ s.db.pending, Authentic config a

private theorem start_preserves {config : Config} {before : NodeState} {e : Event}
    (h : WellFormed config before)
    : WellFormed config
        { before with db := (before.db.start (transaction config) e).store } := by
  let ran := (transaction config e).exec before.db.committed
  cases hr : ((transaction config e).exec before.db.committed).result with
  | error reason =>
      simpa [CCF.OCC.Store.start, hr] using h
  | ok u =>
      cases u
      simp only [CCF.OCC.Store.start, hr]
      refine ⟨h.1, ?_⟩
      intro a mem
      rcases List.mem_append.mp mem with old | new
      · exact h.2 _ old
      · obtain rfl := List.mem_singleton.mp new
        refine ⟨before.db.committed, ?_⟩
        change ran = ⟨ran.normal, ran.outputs, .ok ()⟩
        change ran.result = _ at hr
        generalize ran = r at hr ⊢
        cases r; congr

private theorem apply_state {node : Location} {before after : NodeState}
    {res : CCF.OCC.StepResult Event Table Key Value Output}
    {out : Outputs Location Message Notification}
    (run
      : (Model.Local.apply (Capabilities.record node) before res).run {}
        = some (after, out))
    : after = { before with db := res.store } := by
  unfold Model.Local.apply at run
  cases ho : res.outcome with
  | rejected reason =>
      simp only [ho] at run
      exact (congrArg Prod.fst (Option.some.inj run)).symm
  | ok outputs =>
      simp only [ho] at run
      change (((Capabilities.record node).release outputs).run {}).bind _ = _ at run
      rw [Evaluation.release_record] at run
      exact (congrArg Prod.fst (Option.some.inj run)).symm

private theorem bind_pure_fst {S A B : Type} {m : StateT S Option A} {b b' : B} {s s' : S}
    (h : (m >>= fun _ => pure b).run s = some (b', s'))
    : b = b' := by
  simp only [StateT.run_bind, StateT.run_pure] at h
  cases hm : m.run s with
  | none => simp [hm] at h
  | some p =>
      simp only [hm] at h
      exact congrArg Prod.fst (Option.some.inj h)

private theorem bind_some {S A B : Type} {m : StateT S Option A}
    {f : A → StateT S Option B} {b : B} {s s' : S} (h : (m >>= f).run s = some (b, s'))
    : ∃ a sm, (f a).run sm = some (b, s') := by
  simp only [StateT.run_bind] at h
  cases hm : m.run s with
  | none => simp [hm] at h
  | some p =>
      simp only [hm] at h
      exact ⟨p.1, p.2, h⟩

private theorem perform_preserves {node : Location} {config : Config} {tx : TxID}
    {before after : NodeState} {op : Operation}
    {out : Outputs Location Message Notification} (h : WellFormed config before)
    (run
      : (perform (Capabilities.record node) config tx before op).run {}
        = some (after,out))
    : WellFormed config after := by
  cases op with
  | run e =>
      cases e
      case retry => contradiction
      all_goals
        have eq := apply_state run
        rw [eq]
        exact start_preserves h
  | retry =>
      have state_eq : before = after := by
        simp only [perform, retry] at run
        cases ph : before.phase <;> simp only [ph] at run
        case joining | «open» => contradiction
        case gossiping =>
          obtain ⟨_, _, run⟩ := bind_some run
          exact bind_pure_fst run
        case voting =>
          obtain ⟨_, _, run⟩ := bind_some run
          cases hch : before.chosen with
          | none =>
              simp only [beq_self_eq_true, ↓reduceIte, hch] at run
              exact bind_pure_fst run
          | some _ =>
              simp only [beq_self_eq_true, ↓reduceIte, hch] at run
              obtain ⟨_, _, run⟩ := bind_some run
              exact bind_pure_fst run
        case opening =>
          obtain ⟨_, _, run⟩ := bind_some run
          exact bind_pure_fst run
      exact state_eq ▸ h
  | commit i =>
      simp only [perform] at run
      cases hc : before.db.commit (transaction config) i with
      | none => simp [hc, StateT.run, StateT.failure, failure] at run
      | some res =>
          simp only [hc] at run
          have eq := apply_state run
          rw [eq]
          simp only [CCF.OCC.Store.commit] at hc
          cases ha : before.db.pending[i]? with
          | none => simp [ha] at hc
          | some a =>
              simp only [ha] at hc
              let rest : NodeState :=
                { before with db := { before.db with pending := before.db.pending.eraseIdx i } }
              have wf : WellFormed config rest := ⟨h.1, fun b mem =>
                h.2 b (List.eraseIdx_subset mem)⟩
              split at hc
              · cases Option.some.inj hc
                exact wf
              · split at hc
                · cases Option.some.inj hc
                  exact ⟨publish_unique _ _ _ wf.1, wf.2⟩
                · cases Option.some.inj hc
                  exact start_preserves wf

/-- Neither overlapping runs nor conflict retries can introduce duplicate addresses or
fabricated pending attempts. -/
theorem reachable_wellFormed (config : Model.Config) (s : Model.State)
    (reachable : (Model.transitionSystem config).Reachable s)
    : ∀ entry ∈ s.nodes, WellFormed config.protocol entry.2 := by
  induction reachable
    using @TransitionSystem.Reachable.rec (Model.transitionSystem config) with
  | initial init =>
      intro entry mem
      have hi : entry.2 = initialNode entry.1 := init.2.2.2.2 entry mem
      rw [hi]
      exact ⟨by change (initialStore.map Prod.fst).Nodup; decide, by simp [initialNode]⟩
  | @step before after act _ step ih =>
      have next (n : Location) (op : Operation) (net : List Model.Envelope)
          (step : (do
            let st ← MultiNodeTransitionSystem.nodeState before n
            let (st',o) ← ((Model.protocol config).step (Capabilities.record n) n st op).run {}
            return { nodes := before.nodes.map (fun p => if p.1 == n then (n,st') else p)
                     network := net ++ o.outgoing : Model.State }) = some after) :
          ∀ entry ∈ after.nodes, WellFormed config.protocol entry.2 := by
        obtain ⟨st,lookup,step⟩ := Option.bind_eq_some_iff.mp step
        obtain ⟨⟨st',o⟩,run,step⟩ := Option.bind_eq_some_iff.mp step
        cases Option.some.inj step
        obtain ⟨entry,found,value⟩ := Option.map_eq_some_iff.mp lookup
        have h : WellFormed config.protocol st :=
          value ▸ ih entry (List.mem_of_find?_eq_some found)
        cases tx : Model.recoveredTxID config n with
        | none => simp only [Model.protocol,tx] at run; contradiction
        | some t =>
            simp only [Model.protocol,tx] at run
            have updated := perform_preserves h (tx := t) (op := op) (node := n) run
            intro p mem
            obtain ⟨x,hx,rfl⟩ := List.mem_map.mp mem
            split <;> first | exact updated | exact ih _ hx
      cases act with
      | «local» n input => exact next n _ _ step
      | deliver env =>
          simp only [MultiNodeTransitionSystem.next] at step
          obtain ⟨_,_,step⟩ := Option.bind_eq_some_iff.mp step
          exact next env.target _ _ step

end DisasterRecovery.Proofs.Transactions
