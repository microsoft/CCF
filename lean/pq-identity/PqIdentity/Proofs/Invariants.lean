module

public import PqIdentity.Proofs.Steps
public import CCF.Proofs.Execution

@[expose] public section

namespace PqIdentity.Proofs

open Model
open Model.Node (Effects Input Message NodeState)

theorem stepNode_keys {state next : State} {node : NodeID} {input : Input}
    {effects : Effects} (h : stepNode state node input = some (next, effects))
    : next.nodes.map Prod.fst = state.nodes.map Prod.fst := by
  obtain ⟨_, after, _, _, rfl⟩ := stepNode_eq_some h
  exact nodes_keys_updateNode _ _ after _

theorem step_nodes_keys {state next : State} {action : Action}
    (ran : step state action = some next)
    : next.nodes.map Prod.fst = state.nodes.map Prod.fst := by
  cases stepTrace ran with
  | atomic h => exact stepNode_keys h
  | consensusDelivery _ h =>
      have eq := stepNode_keys h
      exact eq
  | pull h1 h2 | report h1 _ h2 | join h1 _ h2 =>
      exact (stepNode_keys h2).trans (stepNode_keys h1)

theorem reachable_nodes_keys {config : Config} {state : State}
    (reachable : (transitionSystem config).Reachable state)
    : state.nodes.map Prod.fst = config.nodes ∧ (state.nodes.map Prod.fst).Nodup := by
  induction reachable
    using @CCF.TransitionSystem.Reachable.rec (transitionSystem config) with
  | initial initialized =>
      obtain ⟨rfl, _, _, hNodes, hNodup, _⟩ := initialized
      have hKeys : (initialState config).toConsensusState.nodes.map Prod.fst
          = (initialState config).nodes.map Prod.fst := by
        simp [State.toConsensusState, List.map_map, Function.comp_def]
      exact ⟨hKeys.symm.trans hNodes, hKeys ▸ hNodup⟩
  | step _ enabled ih => rw [step_nodes_keys enabled]; exact ih

private theorem reachable_exists_init {system : CCF.TransitionSystem}
    {state : system.State} (reachable : system.Reachable state)
    : ∃ init, system.init init := by
  induction reachable with
  | initial h => exact ⟨_, h⟩
  | step _ _ ih => exact ih

theorem deadlock_free : ∀ config : Config, (transitionSystem config).DeadlockFree := by
  intro config state reachable
  obtain ⟨_, _, subset, nonempty, _⟩ := reachable_exists_init reachable
  obtain ⟨node, hIn⟩ := nonempty
  have hInKeys : node ∈ state.nodes.map Prod.fst :=
    (reachable_nodes_keys reachable).1 ▸ subset node hIn
  obtain ⟨entry, hEntryMem, hEntryFst⟩ := List.mem_map.mp hInKeys
  have hNe : (state.nodes.find? fun e => e.1 == node) ≠ none := by
    intro hNone
    have := List.find?_eq_none.mp hNone entry hEntryMem
    simp [hEntryFst] at this
  cases hF : state.nodes.find? (fun e => e.1 == node) with
  | none => exact (hNe hF).elim
  | some entry =>
      have found : nodeState state node = some entry.2 := by simp [nodeState, hF]
      exact ⟨.crash node, _, stepNode_enabled found rfl⟩

private def KeyEvidence (state : State) (node : NodeID) (key : KeyId) : Prop :=
  TxPayload.commitment key node ∈ state.rolloutTxs
  ∨ ∃ msg ∈ state.messages, msg.target = node ∧ msg.key = key ∧ msg.group = .hybrid

private theorem KeyEvidence.applyNodeStep {state : State} {node : NodeID} {key : KeyId}
    (h : KeyEvidence state node key) (self : NodeID) (after : NodeState) (eff : Effects)
    : KeyEvidence (state.applyNodeStep self after eff) node key := by
  rcases h with tx | ⟨msg, member, rest⟩
  · exact Or.inl (List.mem_append_left _ tx)
  · exact Or.inr ⟨msg, List.mem_append_left _ member, rest⟩

private def HoldsKeys (state : State) : Prop :=
  ∀ node ns,
    nodeState state node = some ns
    -> (∀ key ∈ ns.heldKeys, KeyEvidence state node key)
        ∧ (∀ key, ns.signingIdentity = .joint key -> key ∈ ns.heldKeys)

private theorem preservesKeys {state next : State} {node : NodeID} {input : Input}
    {eff : Effects} (known : HoldsKeys state)
    (ran : stepNode state node input = some (next, eff))
    (received : ∀ msg, input = .receiveKey msg -> msg ∈ state.messages)
    (joined
      : ∀ entries key,
          input = .initAsJoiner entries (some key) -> KeyEvidence state node key)
    : HoldsKeys next := by
  obtain ⟨before, after, found, localRan, rfl⟩ := stepNode_eq_some ran
  have frame := localFrame localRan
  intro other ns look
  by_cases same : other = node
  · subst other
    rw [nodeState_applyNodeStep_eq (effects := eff) found] at look
    cases look
    refine ⟨?_, ?_⟩
    · intro key member
      rcases LocalFrame.keySource frame key member with h | h | ⟨msg, inp, keyEq, group, target⟩
        | ⟨entries, inp⟩
      · exact ((known node before found).1 key h).applyNodeStep _ _ _
      · exact Or.inl (List.mem_append_right _ (Option.mem_toList.mpr h))
      · exact (show KeyEvidence state node key from
          Or.inr ⟨msg, received msg inp, target, keyEq, group⟩).applyNodeStep _ _ _
      · exact (joined entries key inp).applyNodeStep _ _ _
    · intro key joint
      rcases LocalFrame.signingKey frame key joint with ⟨same, preserve⟩ | held
      · exact preserve ((known node before found).2 key (same.symm.trans joint))
      · exact held
  · rw [nodeState_applyNodeStep_ne (state := state) (after := after) (effects := eff) same]
      at look
    exact ⟨fun key held => ((known other ns look).1 key held).applyNodeStep _ _ _,
      (known other ns look).2⟩

private theorem preservesKeys_step {state next : State} {action : Action}
    (known : HoldsKeys state) (ran : step state action = some next)
    : HoldsKeys next := by
  cases stepTrace ran with
  | atomic ran received noJoin _ =>
      exact preservesKeys known ran received (fun e k h => (noJoin e (some k) h).elim)
  | consensusDelivery _ ran =>
      exact preservesKeys (ran := ran) (by exact known) (by simp) (by simp)
  | pull asked sent =>
      exact preservesKeys (preservesKeys known asked (by simp) (by simp)) sent
        (by simp) (by simp)
  | report told _ heard =>
      exact preservesKeys (preservesKeys known told (by simp) (by simp)) heard
        (by simp) (by simp)
  | join sent snap joined =>
      have middle := preservesKeys known sent (by simp) (by simp)
      have evidence := stepNode_eq_some sent
      refine preservesKeys middle joined (by simp) ?_
      intro entries key eq
      obtain ⟨before, after, found, localSent, rfl⟩ := evidence
      have mapped := (Model.Node.Input.initAsJoiner.inj eq).2
      obtain ⟨msg, sentMsg, keyEq⟩ := Option.map_eq_some_iff.mp mapped
      have frame := localFrame localSent
      have target := LocalFrame.joinTarget frame _ _ _ msg rfl sentMsg
      exact Or.inr ⟨msg, List.mem_append_right _ (Option.mem_toList.mpr sentMsg),
        target, keyEq, (LocalFrame.keyMessage frame msg sentMsg).2.1⟩

private theorem reachable_holdsKeys {config : Config} {state : State}
    (reachable : (transitionSystem config).Reachable state)
    : HoldsKeys state := by
  induction reachable
    using @CCF.TransitionSystem.Reachable.rec (transitionSystem config) with
  | initial initialized =>
      obtain ⟨rfl, _⟩ := initialized
      intro node ns found
      simp only [nodeState, Option.map_eq_some_iff] at found
      obtain ⟨entry, h, rfl⟩ := found
      have member := List.mem_of_find?_eq_some h
      obtain ⟨_, _, rfl⟩ := List.mem_map.mp member
      simp
  | step _ ran ih => exact preservesKeys_step ih ran

theorem held_key_provenance
    : ∀ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state : State),
        state ∈ behaviour
        -> ∀ node key,
            key ∈ nodeHeldKeys state node
            -> TxPayload.commitment key node ∈ state.rolloutTxs
                ∨ ∃ msg ∈ state.messages,
                    msg.target = node ∧ msg.key = key ∧ msg.group = .hybrid := by
  intro config behaviour state member node key held
  cases h : nodeState state node with
  | none => simp [nodeHeldKeys, h] at held
  | some ns =>
      exact (reachable_holdsKeys (behaviour.reachable member) node ns h).1 key
        (by simpa [nodeHeldKeys, h] using held)

theorem sign_requires_ledger_key
    : ∀ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state next : State) (node : NodeID) (key : KeyId),
        state ∈ behaviour
        -> step state (.sign node) = some next
        -> (nodeState state node).map
              (fun ns => ledgerIdentity state.rolloutTxs ns.consensus.log)
            = some (.joint key)
        -> key ∈ nodeHeldKeys state node := by
  intro config behaviour state next node key member ran ledger
  obtain ⟨before, _, _, found, localSign, _⟩ := stepNode_map_eq_some ran
  simp only [found, Option.map_some, Option.some.injEq] at ledger
  by_cases id : before.signingIdentity = .joint key
  · simpa [nodeHeldKeys, found]
      using (reachable_holdsKeys (behaviour.reachable member) node before found).2 key id
  · simp [Node.step, Node.sign, ledger, guard, Bind.bind, failure, id] at localSign

/-- What a report claims about `reporter`: it has started, and holds `key` while it runs. -/
private def Holds (state : State) (reporter : NodeID) (key : KeyId) : Prop :=
  ∀ rs,
    nodeState state reporter = some rs
    -> rs.lifecycle ≠ .unstarted ∧ (rs.lifecycle = .running -> key ∈ rs.heldKeys)

private def ReportsTruthful (state : State) : Prop :=
  ∀ node ns reporter key,
    nodeState state node = some ns
    -> (reporter, key) ∈ ns.reports
    -> Holds state reporter key

private theorem preservesReports {state next : State} {node : NodeID} {input : Input}
    {eff : Effects} (known : ReportsTruthful state)
    (ran : stepNode state node input = some (next, eff))
    (fresh
      : ∀ reporter key, input = .receiveReport reporter key -> Holds state reporter key)
    : ReportsTruthful next := by
  obtain ⟨before, after, found, localRan, rfl⟩ := stepNode_eq_some ran
  have frame := localFrame localRan
  intro other ns reporter key look member rs reporterLook
  have claim : Holds state reporter key := by
    by_cases same : other = node
    · subst other
      rw [nodeState_applyNodeStep_eq (effects := eff) found] at look
      cases look
      rcases LocalFrame.reportSource frame (reporter, key) member with old | new
      · exact known node before reporter key found old
      · exact fresh reporter key new
    · rw [nodeState_applyNodeStep_ne (state := state) (after := after) (effects := eff) same]
        at look
      exact known other ns reporter key look member
  by_cases same : reporter = node
  · subst reporter
    rw [nodeState_applyNodeStep_eq (effects := eff) found] at reporterLook
    cases reporterLook
    obtain ⟨started, held⟩ := claim before found
    obtain ⟨stillStarted, kept⟩ := LocalFrame.custody frame started
    exact ⟨stillStarted, fun running => (kept running).2 key (held (kept running).1)⟩
  · rw [nodeState_applyNodeStep_ne (state := state) (after := after) (effects := eff) same]
      at reporterLook
    exact claim rs reporterLook

private theorem preservesReports_step {state next : State} {action : Action}
    (known : ReportsTruthful state) (ran : step state action = some next)
    : ReportsTruthful next := by
  cases stepTrace ran with
  | atomic ran _ _ _ _ noReport =>
      exact preservesReports known ran (fun r k h => (noReport r k h).elim)
  | consensusDelivery _ ran =>
      exact preservesReports (ran := ran) (by exact known) (by simp)
  | pull asked sent =>
      exact preservesReports (preservesReports known asked (by simp)) sent (by simp)
  | report told carried heard =>
      have middle := preservesReports known told (by simp)
      refine preservesReports middle heard ?_
      intro reporter key eq
      obtain ⟨rfl, rfl⟩ := Model.Node.Input.receiveReport.inj eq
      obtain ⟨before, _, found, localTell, rfl⟩ := stepNode_eq_some told
      obtain ⟨rfl, _, _, _, sentKey, sent, running, held⟩ := sendReport_unchanged localTell
      obtain rfl := Option.some.inj (sent.symm.trans carried)
      intro rs look
      rw [unchanged_lookup found] at look
      obtain rfl := Option.some.inj (found.symm.trans look)
      refine ⟨?_, fun _ => held⟩
      rw [running]
      exact fun eq => nomatch eq
  | join sent _ joined =>
      exact preservesReports (preservesReports known sent (by simp)) joined (by simp)

private theorem reachable_reportsTruthful {config : Config} {state : State}
    (reachable : (transitionSystem config).Reachable state)
    : ReportsTruthful state := by
  induction reachable
    using @CCF.TransitionSystem.Reachable.rec (transitionSystem config) with
  | initial initialized =>
      obtain ⟨rfl, _⟩ := initialized
      intro node ns reporter key found member
      simp only [nodeState, Option.map_eq_some_iff] at found
      obtain ⟨entry, h, rfl⟩ := found
      have inNodes := List.mem_of_find?_eq_some h
      obtain ⟨_, _, rfl⟩ := List.mem_map.mp inNodes
      simp at member
  | step _ ran ih => exact preservesReports_step ih ran

theorem reported_nodes_hold_key
    : ∀ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state : State),
        state ∈ behaviour
        -> ∀ node reporter key,
            (reporter, key) ∈ nodeReports state node
            -> nodeLifecycle state reporter = some .running
            -> key ∈ nodeHeldKeys state reporter := by
  intro config behaviour state member node reporter key reported running
  cases look : nodeState state node with
  | none => simp [nodeReports, look] at reported
  | some ns =>
      cases reporterLook : nodeState state reporter with
      | none => simp [nodeLifecycle, reporterLook] at running
      | some rs =>
          have held :=
            (reachable_reportsTruthful (behaviour.reachable member) node ns reporter key look
                (by simpa [nodeReports, look] using reported) rs reporterLook).2
              (by simpa [nodeLifecycle, reporterLook] using running)
          simpa [nodeHeldKeys, reporterLook] using held

end PqIdentity.Proofs
