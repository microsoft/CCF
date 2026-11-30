module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import Consensus.Replay.Interpreter
public import MidTrace.Encoder.OrderGroups
public import MidTrace.Encoder.Stretch
public import MidTrace.Properties.Certificate

import all Consensus.Replay.Interpreter
import all MidTrace.Encoder.OrderGroups
import all MidTrace.Encoder.Stretch
import all MidTrace.Model.InitInvariant
import all MidTrace.Properties.Certificate

namespace Consensus.MidTrace.Proofs.Witnesses

open CCF (Finset)
open Model.Node (NodeID)
open Replay (Group Header ReplayState)
open Consensus.MidTrace.Properties (certify certifyStretched stretchGroupsSeams)

public theorem certify_sound_witness
    : exists (header : Header) (s0 : Model.State),
    exists (groups : Array Group) (final : ReplayState),
      header.bootstrap.Nonempty
      /\ header.declared ≠ []
      /\ groups ≠ #[]
      /\ certify header true s0 groups = .ok final := by
  let header : Header := ⟨{0}, ["A"]⟩
  let groups : Array Group :=
    #[⟨"A", 0, 0, none,
      #[.action (.local "A" (.append [{ content := .signature }])) ⟨"", 0, "append"⟩]⟩]
  let start : ReplayState := { state := header.initial }
  let final := (certify header true start.state groups).toOption.getD start
  refine ⟨header, start.state, groups, final, ?_, by decide, ?_, rfl⟩
  · exact ⟨0, by decide +kernel⟩
  · intro empty
    have sizes : (1 : Nat) = 0 := congrArg Array.size empty
    exact Nat.noConfusion sizes

public theorem replayFrom_sound_witness
    : exists (header : Header) (s0 : Model.State),
    exists (groups : Array Group) (final : ReplayState),
      header.bootstrap.Nonempty
      /\ header.declared ≠ []
      /\ groups ≠ #[]
      /\ Replay.replayFrom header { state := s0 } groups = .ok final := by
  let header : Header := ⟨{0}, ["A"]⟩
  let groups : Array Group :=
    #[⟨"A", 0, 0, none,
      #[.action (.local "A" (.append [{ content := .signature }])) ⟨"", 0, "append"⟩]⟩]
  let start : ReplayState := { state := header.initial }
  let final := (Replay.replayFrom header start groups).toOption.getD start
  refine ⟨header, start.state, groups, final, ?_, by decide, ?_, rfl⟩
  · exact ⟨0, by decide +kernel⟩
  · intro empty
    have sizes : (1 : Nat) = 0 := congrArg Array.size empty
    exact Nat.noConfusion sizes

public theorem certifyStretched_sound_witness
    : exists (header : Header) (s0 : Model.State),
    exists (compressed original : Array Group),
    exists (seams : List (Nat × Nat)) (final : ReplayState),
      header.bootstrap.Nonempty
      /\ header.declared ≠ []
      /\ compressed ≠ #[]
      /\ seams ≠ []
      /\ certifyStretched header true s0 compressed seams original = .ok final := by
  let header : Header := ⟨{0}, ["A"]⟩
  let primary := Model.initialNodeState header.bootstrap 0
  let signature : Model.Node.Entry := ⟨2, .signature⟩
  let node := { primary with log := primary.log ++ [signature], commitIndex := 2 }
  let start : ReplayState := { state := { nodes := [(0, node)] } }
  let compressed : Array Group :=
    #[⟨"A", 0, 0, none,
      #[.action (.local "A" (.append [{ content := .signature }])) ⟨"", 0, "append"⟩]⟩]
  let seams := [(1, 100)]
  let original := stretchGroupsSeams seams compressed
  let final := (certifyStretched header true start.state compressed seams original).toOption.getD start
  refine ⟨
    header,
    start.state,
    compressed,
    original,
    seams,
    final,
    ?_,
    by decide,
    ?_,
    by decide,
    ?_
  ⟩
  · exact ⟨0, by decide +kernel⟩
  · intro empty
    have sizes : (1 : Nat) = 0 := congrArg Array.size empty
    exact Nat.noConfusion sizes
  · have checked : (certifyStretched header true start.state compressed seams original).isOk = true := by
      decide +kernel
    dsimp only [final]
    cases eq : certifyStretched header true start.state compressed seams original with
    | error error => rw [eq] at checked; contradiction
    | ok _ => rfl

public theorem reachable_implies_initInvariant_witness
    : exists (bootstrap : Finset NodeID) (nodes : List NodeID) (s0 : Model.State),
        bootstrap.Nonempty /\ (Model.transitionSystem bootstrap nodes).Reachable s0 := by
  let s0 : Model.State := { nodes := [(0, Model.initialNodeState {0} 0)] }
  have nonempty : ({0} : Finset NodeID).Nonempty := ⟨0, by decide +kernel⟩
  refine ⟨{0}, [0], s0, nonempty, .initial ⟨nonempty, rfl, by decide, rfl, ?_⟩⟩
  rintro entry member
  simp only [s0, List.mem_singleton] at member
  subst entry
  rfl

public theorem orderGroups_perm_witness
    : exists (queues : Array (Array Group)),
        queues.size = 2 /\ (orderGroups queues).size = 2 := by
  let g1 : Group := ⟨"A", 0, 1, none, #[]⟩
  let g2 : Group := ⟨"B", 0, 2, none, #[]⟩
  exact ⟨#[#[g1], #[g2]], rfl, rfl⟩

end Consensus.MidTrace.Proofs.Witnesses
