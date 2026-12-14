module

public import Consensus.Model

import all Consensus.Proofs.SafetyInvariant
import all Consensus.Proofs.Deadlock
import all PqIdentity.Proofs.Consensus.Bounds
import all PqIdentity.Proofs.Consensus.Retirement
import CCF.Proofs.Finset
import CCF.Proofs.Function
import all Init.Control.State

/-! Membership, retirement and voting quorums for signed log prefixes. -/

namespace PqIdentity.Recovery

open Consensus Consensus.Proofs
open CCF CCF.MultiNodeTransitionSystem
open Model.Node

private theorem mem_of_suffix {α : Type} {xs ys : List α} {x : α}
    (hs : xs <:+ ys) (hx : x ∈ xs)
    : x ∈ ys := by
  obtain ⟨pre, rfl⟩ := hs
  exact List.mem_append_right pre hx

private theorem retiredCommittedNodes_mono {xs ys : List Entry} (hpre : xs <+: ys)
    {n : NodeID} (hn : n ∈ retiredCommittedNodes xs)
    : n ∈ retiredCommittedNodes ys := by
  obtain ⟨e, he, hnE⟩ := Deadlock.mem_retiredCommittedNodes.mp hn
  exact Deadlock.mem_retiredCommittedNodes.mpr ⟨e, hpre.subset he, hnE⟩

private theorem not_retConf_of_canStartElection {self : NodeID} {state : NodeState}
    (logOk : Deadlock.Logs.LogOK state.log)
    (retOk : LogRetireOK state.log state.commitIndex)
    (can : canStartElection state self)
    : self ∉ retiredCommittedNodes state.committedLog := by
  rcases can.2.1 with inSigned | inRetComp
  · intro hconf
    have hconfLog : self ∈ retiredCommittedNodes state.log :=
      retiredCommittedNodes_mono (List.take_prefix _ _) hconf
    have hnotAct := not_in_activeMembers_of_retireConfirm logOk retOk hconfLog
    obtain ⟨c, hcS, hselfC⟩ := mem_configurationMembers_iff.mp inSigned
    exact hnotAct (mem_configurationMembers_iff.mpr ⟨c, (List.mem_filter.mp hcS).1, hselfC⟩)
  · exact (Finset.mem_sdiff.mp inRetComp).2

private theorem retirementIndex_some_of_removed {self : NodeID} {log : List Entry}
    (hrem : self ∈ removedNodes log)
    : (retirementIndexInLog self log).isSome = true := by
  unfold retirementIndexInLog
  have hmem : self ∈ configurationMembers (configurationHistory log) := (Finset.mem_sdiff.mp hrem).1
  have hnotLast : self ∉ latestConfigurationMembers (configurationHistory log) := (Finset.mem_sdiff.mp hrem).2
  have hne : configurationHistory log ≠ [] := by
    intro hemp; simp [hemp, configurationMembers] at hmem
  -- Adjacent configurations witness the transition from member to non-member.
  have hfind : forall (xs : List Configuration) (hne' : xs ≠ []),
      (exists c, c ∈ xs /\ self ∈ c.nodes) -> self ∉ (xs.getLast hne').nodes
      -> ((xs.zip xs.tail).find? fun (a, b) => decide (self ∈ a.nodes /\ self ∉ b.nodes)).isSome = true := by
    intro xs
    induction xs with
    | nil => intro hne'; exact absurd rfl hne'
    | cons hd tl ih =>
        intro _ ⟨c, hcM, hcSelf⟩ hnotL
        cases tl with
        | nil =>
            simp only [List.mem_singleton] at hcM; subst hcM
            simp only [List.getLast_singleton] at hnotL
            exact absurd hcSelf hnotL
        | cons hd2 tl2 =>
            simp only [List.tail_cons, List.zip_cons_cons, List.find?_cons]
            by_cases hpair : self ∈ hd.nodes /\ self ∉ hd2.nodes
            · simp [hpair]
            · have hdec : decide (self ∈ hd.nodes /\ self ∉ hd2.nodes) = false := by
                simpa using hpair
              rw [hdec]
              apply ih (List.cons_ne_nil hd2 tl2)
              · rcases List.mem_cons.mp hcM with rfl | htl
                · have hin2 : self ∈ hd2.nodes := by
                    by_cases h2 : self ∈ hd2.nodes
                    · exact h2
                    · exact absurd ⟨hcSelf, h2⟩ hpair
                  exact ⟨hd2, List.mem_cons_self, hin2⟩
                · exact ⟨c, htl, hcSelf⟩
              · simpa using hnotL
  have hres := hfind (configurationHistory log) hne (mem_configurationMembers_iff.mp hmem)
    (by rwa [Deadlock.Configs.latest_eq hne] at hnotLast)
  cases hf
        : ((configurationHistory log).zip (configurationHistory log).tail).find?
            (fun (a, b) => decide (self ∈ a.nodes /\ self ∉ b.nodes)) with
  | none => rw [hf] at hres; simp at hres
  | some p => dsimp only; rw [hf]; rfl

private theorem logOK_of_exec [Config.InitialConfiguration] {nodes : List NodeID}
    {history : Safety.History} (exec : Safety.Exec nodes history)
    {state : Model.State} {rest : Safety.History} (hsuf : state :: rest <:+ history)
    {node : NodeID} {local_ : NodeState} (hmem : (node, local_) ∈ state.nodes)
    : Deadlock.Logs.LogOK local_.log := by
  rcases Nat.eq_zero_or_pos local_.log.length with h0 | hpos
  · rw [List.length_eq_zero_iff.mp h0]; exact Deadlock.Logs.LogOK.nil
  · have invS := (Safety.good_of_exec exec) _ hsuf (List.cons_ne_nil _ _)
    obtain ⟨canonLog, hcan, hlen, htake⟩ := invS.anchor node local_ local_.log.length hmem hpos (Nat.le_refl _)
    obtain ⟨earlier, hsufE, l, ls, hcn, rfl⟩ := hcan
    have hneE : earlier ≠ [] := by
      cases earlier with
      | nil => exact False.elim (by cases hcn.1)
      | cons _ _ => exact List.cons_ne_nil _ _
    have hok := Deadlock.Logs.leader_logs_of_exec exec earlier (hsufE.trans hsuf) hneE l ls _ hcn
    have hpre : local_.log <+: ls.log := by
      rw [← List.take_length (l := local_.log), htake]
      exact List.take_prefix _ _
    exact hok.prefix hpre

private theorem hasQuorum_inter_members {configs : List Configuration}
    {voters : Finset NodeID} (hq : hasQuorum configs voters)
    : hasQuorum configs (voters ∩ configurationMembers configs) := by
  refine ⟨hq.1, List.all_eq_true.mpr fun c hc => ?_⟩
  have hmaj := List.all_eq_true.mp hq.2 c hc
  simp only [decide_eq_true_eq, hasConfigurationMajority] at hmaj ⊢
  have heq : voters ∩ configurationMembers configs ∩ c.nodes = voters ∩ c.nodes := by
    apply Finset.ext; intro x; simp only [Finset.mem_inter]
    exact ⟨fun h => ⟨h.1.1, h.2⟩, fun h => ⟨⟨h.1, mem_configurationMembers_iff.mpr ⟨c, hc, h.2⟩⟩, h.2⟩⟩
  rw [heq]; exact hmaj

/-- `configurationHistory (log.take m)` is exactly `(configurationHistory log).filter (·.index <= m)`. -/
private theorem configurationHistory_take (log : List Entry) (m : Nat)
    : configurationHistory (log.take m)
      = (configurationHistory log).filter fun c => decide (c.index <= m) := by
  have hgen : forall (xs : List Entry) (k n : Nat),
      ((xs.take n).zipIdx k).filterMap (fun (e, idx) => e.content.metadata.configuration.map fun ns => ({ index := idx, nodes := ns } : Configuration))
      = ((xs.zipIdx k).filterMap (fun (e, idx) => e.content.metadata.configuration.map fun ns => ({ index := idx, nodes := ns } : Configuration))).filter
          fun c => decide (c.index < k + n) := by
    intro xs
    induction xs with
    | nil => intro k n; simp
    | cons hd tl ih =>
        intro k n
        cases n with
        | zero =>
            simp only [List.take_zero, List.zipIdx_nil, List.filterMap_nil, Nat.add_zero]
            symm
            refine List.filter_eq_nil_iff.mpr fun c hc => ?_
            obtain ⟨⟨e, idx⟩, hmemZ, hmap⟩ := List.mem_filterMap.mp hc
            obtain ⟨ns, _, heq⟩ := Option.map_eq_some_iff.mp hmap
            have hge := (List.mem_zipIdx hmemZ).1
            rw [← heq]; simp; omega
        | succ n' =>
            simp only [List.take_succ_cons, List.zipIdx_cons, List.filterMap_cons]
            have hih := ih (k + 1) n'
            have hadd : k + 1 + n' = k + (n' + 1) := by omega
            rw [hadd] at hih
            cases hcfg : hd.content.metadata.configuration with
            | none => simp [hih]
            | some ns =>
                have hlt : k < k + (n' + 1) := by omega
                simp [hlt, hih]
  unfold configurationHistory
  have h := hgen log 1 m
  have hpred : (fun (c : Configuration) => decide (c.index < 1 + m))
      = (fun (c : Configuration) => decide (c.index <= m)) := by
    funext c; simp only [Nat.lt_succ_iff, Nat.add_comm 1 m]
  rwa [hpred] at h

/-- Filtering `activeConfigurations log ci` to `<= m` (when `ci <= m`) depends only on `log.take m`. -/
private theorem activeConfigurations_filter_eq_take (log : List Entry) {ci m : Nat}
    (hle : ci <= m)
    : ((activeConfigurations log ci).filter fun c => decide (c.index <= m))
      = activeConfigurations (log.take m) ci := by
  unfold activeConfigurations
  dsimp only
  rw [configurationHistory_take log m]
  have hfiltComm :
      ((configurationHistory log).filter fun c => decide (c.index <= m)).filter (fun c => decide (c.index <= ci))
      = (configurationHistory log).filter fun c => decide (c.index <= ci) := by
    rw [List.filter_filter]
    apply List.filter_congr
    intro c _
    by_cases h1 : c.index <= ci
    · have h2 : c.index <= m := Nat.le_trans h1 hle
      simp [h1, h2]
    · simp [h1]
  rw [hfiltComm]
  -- The dropped configurations all precede the cutoff, so filtering commutes with dropping.
  have hsorted := Deadlock.Configs.history_sorted log
  have hleLen : ((configurationHistory log).filter fun c => decide (c.index <= ci)).length - 1
      <= ((configurationHistory log).filter fun c => decide (c.index <= m)).length := by
    have hsub : ((configurationHistory log).filter fun c => decide (c.index <= ci)).length
        <= ((configurationHistory log).filter fun c => decide (c.index <= m)).length := by
      have hgen : forall (xs : List Configuration),
          (xs.filter fun c => decide (c.index <= ci)).length
          <= (xs.filter fun c => decide (c.index <= m)).length := by
        intro xs; induction xs with
        | nil => simp
        | cons hd tl ih =>
            simp only [List.filter_cons]
            by_cases h1 : hd.index <= ci
            · have h2 : hd.index <= m := Nat.le_trans h1 hle
              simp [h1, h2]; omega
            · by_cases h2 : hd.index <= m <;> simp [h1, h2] <;> omega
      exact hgen _
    omega
  have hdropFilt : forall (xs : List Configuration) (k : Nat),
      xs.Pairwise (fun a b => a.index < b.index)
      -> k <= (xs.filter fun c => decide (c.index <= m)).length
      -> (xs.drop k).filter (fun c => decide (c.index <= m))
         = (xs.filter fun c => decide (c.index <= m)).drop k := by
    intro xs
    induction xs with
    | nil => intro k _ _; simp
    | cons hd tl ih =>
        intro k hpw hk
        cases k with
        | zero => simp
        | succ k' =>
            have ⟨hrel, htl⟩ := List.pairwise_cons.mp hpw
            have hhdLe : hd.index <= m := by
              by_cases h1 : hd.index <= m
              · exact h1
              · exfalso
                have hfl : ((hd :: tl).filter fun c => decide (c.index <= m)) = [] :=
                  List.filter_eq_nil_iff.mpr fun c hc => by
                    rcases List.mem_cons.mp hc with rfl | hcT
                    · simpa using h1
                    · have := hrel c hcT; simp; omega
                rw [hfl] at hk; simp at hk
            simp only [List.drop_succ_cons, List.filter_cons, decide_eq_true hhdLe, ite_true] at hk ⊢
            exact ih k' htl (Nat.le_of_succ_le_succ hk)
  exact hdropFilt _ _ hsorted hleLen

end PqIdentity.Recovery
