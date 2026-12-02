-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

module

public import KvRust.AcquireRefinement
public import KvRust.ApplyRefinement
public import KvRust.Environment
public import KvRust.LifecycleRefinement
public import KvRust.OperateRefinement

@[expose] public section

namespace KvRust

open Aeneas.Std
open Kv.Model

/-- Translate every single-store native input into an action of the original model. -/
def modelAction (encode : List U8 → String) (sid : Nat) : CcfKv.engine.Action → Action
  | .Begin id => .txCreate sid id.val
  | .End id => .txEnd sid id.val
  | .SetTerm term => .setTerm sid term.val
  | .Snapshot id => .snapshot sid id.val
  | .Acquire id m => .acquire sid id.val (encode (alloc.vec.Vec.val m))
  | .Operate id m op => .operation sid id.val ((operationCase op).model encode m)
  | .CommitBegin id => .commitBegin sid id.val
  | .Apply id => .apply sid id.val
  | .CommitResult id outcome => .commitResult sid id.val (modelOutcome outcome)
  | .Compact cut => .compact sid cut.val
  | .Rollback cut term => .rollback sid cut.val term.val

/-- Capacity for retirement queue operations on reclamation paths (`End`, `Compact`, `Rollback`). -/
def QueueRoom (n : CcfKv.engine.Store) : Prop :=
  2 * (n.history.index.values.dirs.val.length + n.history.index.values.rows.val.length)
    + 1
  ≤ Usize.max

/-- Exclude overflow of Rust counters and length arithmetic; the reference uses unbounded sizes. -/
def FitsAction (encode : List U8 → String) (sid : Nat)
    (n : CcfKv.engine.Store) (ow : OpaqueState)
    : CcfKv.engine.Action → Prop
  | .Begin id => find n.txs.val id = none → n.txs.val.length < Usize.max
  | .End _ => QueueRoom n
  | .Acquire id _ => FitsAcquire n id
  | .Operate id m op => FitsOperate encode sid n ow.base id m (operationCase op)
  | .Apply id => FitsApply n id
  | .Compact _ =>
      QueueRoom n
      ∧ n.history.retained.val.length + n.history.activeFrames.length ≤ Usize.max
  | .Rollback _ _ => QueueRoom n
  | _ => True

/-- The extracted store takes the same enabled transitions as `opaqueExecute` on representable
inputs, returning identical observations except that scans and apply reports may permute their
bindings. A reference rejection leaves the native store unchanged. -/
theorem execute_matches (encode : List U8 → String) (inj : Function.Injective encode)
    (order : PreservesByteOrder encode) (sid : Nat)
    (n : CcfKv.engine.Store) (ow : OpaqueState) (action : CcfKv.engine.Action)
    (rel : StateMatches encode sid n ow) (room : FitsAction encode sid n ow action)
    : WP.spec (CcfKv.engine.Store.execute n action)
        (StepMatches encode sid (modelAction encode sid action) n
          (opaqueExecute ow (modelAction encode sid action))) := by
  cases action with
  | Begin id => exact begin_step_matches encode sid n ow id rel room
  | End id => exact end_step_matches encode inj sid n ow id rel room
  | SetTerm term => exact set_term_step_matches encode sid n ow term rel
  | Snapshot id => exact snapshot_step_matches encode sid n ow id rel
  | Acquire id m => exact acquire_step_matches encode inj sid n ow id m rel room
  | Operate id m op =>
      have he : (operationCase op).rust = op := by cases op <;> rfl
      simpa only [modelAction, he]
        using operate_step_matches encode inj order sid n ow id m (operationCase op) rel
          room
  | CommitBegin id => exact commit_begin_step_matches encode sid n ow id rel
  | Apply id => exact apply_step_matches encode inj sid n ow id rel room
  | CommitResult id result =>
      exact commit_result_step_matches encode sid n ow id result rel
  | Compact cut => exact compact_step_matches encode inj sid n ow cut rel room.1 room.2
  | Rollback cut term => exact rollback_step_matches encode sid n ow cut term rel room

/-- Whenever an action is not a stale-snapshot acquisition (i.e., `snapshotAvailable` holds
for `.Acquire`), the extracted Rust store agrees step-for-step with upstream `Kv.Model.execute`. -/
theorem execute_matches_upstream_when_non_stale (encode : List U8 → String)
    (inj : Function.Injective encode) (order : PreservesByteOrder encode) (sid : Nat)
    (n : CcfKv.engine.Store) (ow : OpaqueState) (action : CcfKv.engine.Action)
    (rel : StateMatches encode sid n ow) (room : FitsAction encode sid n ow action)
    (hNonStale
      : ∀ s t snap id m,
          action = .Acquire id m
          → lookupTx ow.base sid id.val = some (s, t)
          → t.snapshot = some snap
          → t.phase = .active
          → find t.globalViews (encode (alloc.vec.Vec.val m)) = none
          → snapshotAvailable ow sid id.val s snap = true)
    : WP.spec (CcfKv.engine.Store.execute n action)
        (fun actual =>
          match execute ow.base (modelAction encode sid action) with
          | none => actual = (.Err .Disabled, n)
          | some (modelBase, output) =>
              ∃ nativeOutput ow',
                actual.1 = .Ok nativeOutput
                ∧ OutputMatches (modelAction encode sid action)
                    (modelOutput encode nativeOutput) output
                ∧ ow'.base = modelBase
                ∧ StateMatches encode sid actual.2 ow') := by
  have hag :
      (opaqueExecute ow (modelAction encode sid action)).map (fun p => (p.1.base, p.2))
      = execute ow.base (modelAction encode sid action) := by
    apply opaque_execute_agrees_with_model
    intro sid' tid' m' s t snap hact hlu hsn hph hgv
    cases action with
    | Acquire id m =>
        simp only [modelAction, Action.acquire.injEq] at hact
        rcases hact with ⟨rfl, rfl, rfl⟩
        exact hNonStale s t snap id m rfl hlu hsn hph hgv
    | Begin _ | End _ | SetTerm _ | Snapshot _ | Operate _ _ _ | CommitBegin _
    | Apply _ | CommitResult _ _ | Compact _ | Rollback _ _ =>
        simp [modelAction] at hact
  apply WP.spec_mono (execute_matches encode inj order sid n ow action rel room)
  intro actual hstep
  rw [← hag]
  cases ho : opaqueExecute ow (modelAction encode sid action) with
  | none =>
      simpa [ho, StepMatches] using hstep
  | some pair =>
      rcases pair with ⟨ow', out⟩
      simp only [ho, StepMatches, Option.map_some] at hstep ⊢
      obtain ⟨nativeOut, hok, hobs, hrel⟩ := hstep
      exact ⟨nativeOut, ow', hok, hobs, rfl, hrel⟩

/-- Relate an optional action result modulo relaxed scan/apply ordering. -/
def OptionOutputMatches (action : Action) : Option Output → Option Output → Prop
  | none, none => True
  | some actual, some expected => OutputMatches action actual expected
  | _, _ => False

/-- Relate two complete trace output lists step by step against their input actions. -/
def TraceOutputsMatch (encode : List U8 → String) (sid : Nat)
    : List CcfKv.engine.Action → List (Option Output) → List (Option Output) → Prop
  | [], [], [] => True
  | a :: actions, x :: xs, y :: ys =>
      OptionOutputMatches (modelAction encode sid a) x y
      ∧ TraceOutputsMatch encode sid actions xs ys
  | _, _, _ => False

/-- Project an externally visible result, including the rejected-action marker. -/
def observeResult (encode : List U8 → String)
    : core.result.Result CcfKv.engine.Output CcfKv.engine.Error → Option Output
  | .Ok out => some (modelOutput encode out)
  | .Err _ => none

/-- An action rejected by the opaque model is observed as `none` and does not advance it. -/
def modelNext (ow : OpaqueState) (result : Option (OpaqueState × Output)) : OpaqueState :=
  (result.map Prod.fst).getD ow

/-- A sequence is in bounds when each requested transition can be represented.
This predicate does not assume that native steps succeed, or that their outputs or states agree. -/
def FitsTrace (encode : List U8 → String) (sid : Nat)
    : List CcfKv.engine.Action → CcfKv.engine.Store → OpaqueState → Prop
  | [], _, _ => True
  | a :: rest, n, ow =>
      FitsAction encode sid n ow a
      ∧ ∀ r,
          CcfKv.engine.Store.execute n a = .ok r
          → FitsTrace encode sid rest r.2
              (modelNext ow (opaqueExecute ow (modelAction encode sid a)))

/-- Fold the actual extracted dispatcher, retaining every action's visible result. -/
def runNative (encode : List U8 → String)
    : List CcfKv.engine.Action → CcfKv.engine.Store
      → Result (CcfKv.engine.Store × List (Option Output))
  | [], n => .ok (n, [])
  | a :: rest, n => do
      let (result, next) ← CcfKv.engine.Store.execute n a
      let (after, outputs) ← runNative encode rest next
      Result.ok (after, observeResult encode result :: outputs)

/-- Fold the opaque KV reference model over the same inputs. -/
def runReference (encode : List U8 → String) (sid : Nat)
    : List CcfKv.engine.Action → OpaqueState → OpaqueState × List (Option Output)
  | [], ow => (ow, [])
  | a :: rest, ow =>
      let result := opaqueExecute ow (modelAction encode sid a)
      let (after, outputs) := runReference encode sid rest (modelNext ow result)
      (after, result.map Prod.snd :: outputs)

private theorem returned {α : Type} {r : Result α} {p : α → Prop} (h : WP.spec r p)
    : ∃ v, r = .ok v ∧ p v := by
  cases r using Result.cases with
  | ret v => exact ⟨v, rfl, by simpa using h⟩
  | vis _ _ => simp at h
  | div => simp at h

private theorem fitsTrace_take (encode : List U8 → String) (sid : Nat)
    (actions : List CcfKv.engine.Action) (k : Nat)
    (n : CcfKv.engine.Store) (ow : OpaqueState)
    (h : FitsTrace encode sid actions n ow)
    : FitsTrace encode sid (actions.take k) n ow := by
  induction actions generalizing k n ow with
  | nil => simp [FitsTrace]
  | cons a rest ih =>
      cases k with
      | zero => simp [FitsTrace]
      | succ k' =>
          obtain ⟨fit, fitRest⟩ := h
          exact ⟨fit, fun r hr => ih k' r.2 _ (fitRest r hr)⟩

/-- All finite in-bounds runs from related states return matching observations and end related. -/
theorem run_matches (encode : List U8 → String) (inj : Function.Injective encode)
    (order : PreservesByteOrder encode) (sid : Nat)
    (actions : List CcfKv.engine.Action) (n : CcfKv.engine.Store) (ow : OpaqueState)
    (rel : StateMatches encode sid n ow) (room : FitsTrace encode sid actions n ow)
    : WP.spec (runNative encode actions n)
        (fun (after, outputs) =>
          TraceOutputsMatch encode sid actions outputs
            (runReference encode sid actions ow).2
          ∧ StateMatches encode sid after (runReference encode sid actions ow).1) := by
  induction actions generalizing n ow with
  | nil => simp [runNative, runReference, TraceOutputsMatch, rel]
  | cons a rest ih =>
      obtain ⟨fit, fitRest⟩ := room
      let obs := opaqueExecute ow (modelAction encode sid a)
      obtain ⟨⟨result, next⟩, he, hr⟩ :=
        returned (execute_matches encode inj order sid n ow a rel fit)
      change StepMatches encode sid (modelAction encode sid a) n obs (result, next) at hr
      have hs
          : StateMatches encode sid next (modelNext ow obs)
            ∧ OptionOutputMatches (modelAction encode sid a)
                (observeResult encode result) (obs.map Prod.snd) := by
        cases ho : obs with
        | none =>
            simp only [ho, StepMatches] at hr
            cases hr
            exact ⟨rel, trivial⟩
        | some pair =>
            obtain ⟨state, out⟩ := pair
            simp only [ho, StepMatches] at hr
            obtain ⟨nativeOut, hret, hobs, hrel⟩ := hr
            exact ⟨hrel, by simpa [hret, observeResult, OptionOutputMatches] using hobs⟩
      simp only [runNative, he, bind_ok]
      change WP.spec (do
        let (after, outputs) ← runNative encode rest next
        Result.ok (after, observeResult encode result :: outputs)) _
      apply WP.spec_bind (ih next (modelNext ow obs) hs.1 (fitRest _ he))
      rintro ⟨after, outputs⟩ ⟨hout, hrel⟩
      have hstep : runReference encode sid (a :: rest) ow =
          ((runReference encode sid rest (modelNext ow obs)).1,
            obs.map Prod.snd :: (runReference encode sid rest (modelNext ow obs)).2) := by
        change (match runReference encode sid rest (modelNext ow obs) with
          | (s, outs) => (s, obs.map Prod.snd :: outs)) = _
        cases runReference encode sid rest (modelNext ow obs)
        rfl
      change WP.spec (Result.ok (after, observeResult encode result :: outputs)) _
      rw [WP.spec_ok, hstep]
      exact ⟨⟨hs.2, hout⟩, hrel⟩

/-- Construct a native store and run any finite in-bounds action trace against the opaque model. -/
theorem initialized_run_matches (sid : Nat) (term : U64)
    (actions : List CcfKv.engine.Action)
    : WP.spec (CcfKv.engine.Store.new term)
        (fun n =>
          ∃ ow,
            opaqueExecute {} (.storeCreate sid term.val) = some (ow, .unit)
            ∧ (FitsTrace encodeBytes sid actions n ow
                → WP.spec (runNative encodeBytes actions n)
                    (fun (after, outputs) =>
                      TraceOutputsMatch encodeBytes sid actions outputs
                        (runReference encodeBytes sid actions ow).2
                      ∧ StateMatches encodeBytes sid after
                          (runReference encodeBytes sid actions ow).1))) := by
  apply WP.spec_mono (new_matches encodeBytes sid term)
  intro n ⟨ow, he, rel⟩
  exact ⟨ow, he, run_matches encodeBytes encodeBytes_injective encodeBytes_preservesByteOrder sid actions n ow rel⟩

/-- End-to-end transaction-view opacity for the extracted Rust KV: at every prefix `k` of
any finite in-bounds execution starting from `Store.new term`, the extracted Rust store
ends in a state related to a reachable `OpaqueState` in which every live attempt satisfies
`Kv.Properties.OpaqueView`. -/
theorem initialized_run_preserves_opaque_view (sid : Nat) (term : U64)
    (actions : List CcfKv.engine.Action)
    : WP.spec (CcfKv.engine.Store.new term)
        (fun n =>
          ∃ ow,
            opaqueExecute {} (.storeCreate sid term.val) = some (ow, .unit)
            ∧ (FitsTrace encodeBytes sid actions n ow
                → ∀ k : Nat,
                    WP.spec (runNative encodeBytes (actions.take k) n)
                      (fun (after, outputs) =>
                        let ref := runReference encodeBytes sid (actions.take k) ow
                        TraceOutputsMatch encodeBytes sid (actions.take k) outputs ref.2
                        ∧ StateMatches encodeBytes sid after ref.1
                        ∧ ∀ tid t,
                            find ref.1.base.txs tid = some t
                            → Kv.Properties.OpaqueView t))) := by
  apply WP.spec_mono (new_matches encodeBytes sid term)
  intro n ⟨ow, he, rel⟩
  refine ⟨ow, he, fun hfit k => ?_⟩
  apply WP.spec_mono
    (run_matches encodeBytes encodeBytes_injective encodeBytes_preservesByteOrder sid
      (actions.take k) n ow rel (fitsTrace_take encodeBytes sid actions k n ow hfit))
  rintro ⟨after, outputs⟩ ⟨hout, hrel⟩
  exact ⟨hout, hrel, fun tid t ht => opaque_reachable_opaque_view _ hrel.reachable tid t ht⟩

/-- The exact PR #8795 rollback-opacity witness sequence (where upstream `Kv.Model`
violates `OpaqueExecution`), executed on the opaque model that Rust KV simulates:
the lazy `acquire` of `"b"` after rollback returns `.unavailable`, and every live
attempt at every prefix satisfies `Kv.Properties.OpaqueView`. -/
def opacityWitnessPrefix : List Action :=
  [
    .storeCreate 1 0,
    .txCreate 1 1,
    .snapshot 1 1,
    .acquire 1 1 "a",
    .acquire 1 1 "b",
    .operation 1 1 (.write "a" "00" (some "11")),
    .operation 1 1 (.write "b" "00" (some "11")),
    .commitBegin 1 1,
    .apply 1 1,
    .commitResult 1 1 .success,
    .txEnd 1 1,
    .txCreate 1 2,
    .snapshot 1 2,
    .acquire 1 2 "a",
    .operation 1 2 (.get "a" "00" false),
    .rollback 1 0 1
  ]

def runOpaqueOutputs (ow : OpaqueState) : List Action → Option (OpaqueState × List Output)
  | [] => some (ow, [])
  | a :: rest =>
      (opaqueExecute ow a).bind
        fun (next, out) =>
          (runOpaqueOutputs next rest).map fun (final, outs) => (final, out :: outs)

/-- On the exact `#8795` counterexample prefix, `opaqueExecute` (simulated by Rust KV)
rejects the post-rollback lazy acquisition of `"b"` as `.unavailable`, preventing the
mixed-version view and preserving `OpaqueView` at every prefix. -/
theorem opacity_witness_returns_unavailable
    : (∃ ow outs ow',
        runOpaqueOutputs {} opacityWitnessPrefix = some (ow, outs)
        ∧ opaqueExecute ow (.acquire 1 2 "b") = some (ow', .unavailable))
      ∧ OpaqueModelExecution {} (opacityWitnessPrefix ++ [.acquire 1 2 "b"]) := by
  refine ⟨?_, opaque_model_opaque_execution _⟩
  have h : ((runOpaqueOutputs {} opacityWitnessPrefix).bind fun (ow, _) =>
      (opaqueExecute ow (.acquire 1 2 "b")).map Prod.snd) = some .unavailable := by
    decide +kernel
  cases hr : runOpaqueOutputs {} opacityWitnessPrefix with
  | none => simp [hr] at h
  | some p =>
      rcases p with ⟨ow, outs⟩
      simp only [hr, Option.bind_some] at h
      cases ha : opaqueExecute ow (.acquire 1 2 "b") with
      | none => simp [ha] at h
      | some q =>
          rcases q with ⟨ow', out⟩
          simp only [ha, Option.map_some, Option.some.injEq] at h
          subst out
          exact ⟨ow, outs, ow', rfl, ha⟩

end KvRust
