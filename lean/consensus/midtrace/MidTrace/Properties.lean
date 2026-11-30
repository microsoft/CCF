module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import MidTrace.Model.InitInvariant
public import MidTrace.Properties.Certificate
public import MidTrace.Encoder.Stretch
public import MidTrace.Encoder.OrderGroups
public import Consensus.Replay.Interpreter
public import CCF.Execution

import MidTrace.Proofs.Certificate
import MidTrace.Proofs.Stretch
import MidTrace.Proofs.OrderGroups
import MidTrace.Proofs.Witnesses

@[expose] public section

/-!
Theorems about mid-trace certification, each paired with a witness that
satisfies its preconditions.
-/

namespace Consensus.MidTrace.Properties

open CCF (Finset)
open Model.Node (NodeID)
open Replay (Group Header ReplayState)

/-- Passing the certification gate checks `InitInvariant` when enabled and yields a
concrete replay of the suffix. -/
theorem certify_sound
    : forall (header : Header) (checkInvariant : Bool) (s0 : Model.State)
              (groups : Array Group) (final : ReplayState),
        certify header checkInvariant s0 groups = .ok final
        -> (checkInvariant = true -> InitInvariant.check header.bootstrap s0 = .ok ())
            /\ exists actions,
                ValidInstructions header { state := s0 }
                  (groups.toList.flatMap fun group => group.instructions.toList) actions
                  final
                /\ CCF.Execution.Run (Model.transitionSystem header.bootstrap []) s0
                    actions final.state := by
  exact Proofs.Certificate.certify_sound

/-- Witness: a nonempty certified replay from bootstrap succeeds with invariant checking
enabled. -/
theorem certify_sound_witness
    : exists (header : Header) (s0 : Model.State),
    exists (groups : Array Group) (final : ReplayState),
      header.bootstrap.Nonempty
      /\ header.declared ≠ []
      /\ groups ≠ #[]
      /\ certify header true s0 groups = .ok final := by
  exact Proofs.Witnesses.certify_sound_witness

/-- Passing the compressed stretch gate implies there exists a starting state for the
original uncompressed suffix that satisfies `InitInvariant` (when enabled) and concretely
replays `original`. -/
theorem certifyStretched_sound
    : forall (header : Header) (checkInvariant : Bool) (s0 : Model.State)
              (compressed original : Array Group) (seams : List (Nat × Nat))
              (final : ReplayState),
        certifyStretched header checkInvariant s0 compressed seams original = .ok final
        -> exists s0',
            (checkInvariant = true -> InitInvariant.check header.bootstrap s0' = .ok ())
            /\ (Replay.replayFrom header { state := s0' } original).isOk := by
  exact Proofs.Stretch.certifyStretched_exists

/-- Witness: certification succeeds for an append after a nonempty stretch seam. -/
theorem certifyStretched_sound_witness
    : exists (header : Header) (s0 : Model.State),
    exists (compressed original : Array Group),
    exists (seams : List (Nat × Nat)) (final : ReplayState),
      header.bootstrap.Nonempty
      /\ header.declared ≠ []
      /\ compressed ≠ #[]
      /\ seams ≠ []
      /\ certifyStretched header true s0 compressed seams original = .ok final := by
  exact Proofs.Witnesses.certifyStretched_sound_witness

/-- Successful replay from the supplied cut justifies every observation in order
and yields a run of the consensus model. -/
theorem replayFrom_sound
    : forall (header : Header) (s0 : Model.State) (groups : Array Group)
              (final : ReplayState),
        Replay.replayFrom header { state := s0 } groups = .ok final
        -> exists actions,
            ValidInstructions header { state := s0 }
              (groups.toList.flatMap fun group => group.instructions.toList) actions final
            /\ CCF.Execution.Run (Model.transitionSystem header.bootstrap []) s0 actions
                final.state := by
  exact Proofs.Certificate.replayFrom_sound

/-- Witness: a nonempty replay with a signature append from bootstrap succeeds. -/
theorem replayFrom_sound_witness
    : exists (header : Header) (s0 : Model.State),
    exists (groups : Array Group) (final : ReplayState),
      header.bootstrap.Nonempty
      /\ header.declared ≠ []
      /\ groups ≠ #[]
      /\ Replay.replayFrom header { state := s0 } groups = .ok final := by
  exact Proofs.Witnesses.replayFrom_sound_witness

/-- The concrete cut checker accepts every reachable state with the original
bootstrap configuration or no bootstrap information. -/
theorem reachable_implies_initInvariant
    : forall (bootstrap : Finset NodeID) (nodes : List NodeID) (s0 : Model.State),
        (Model.transitionSystem bootstrap nodes).Reachable s0
        -> InitInvariant.check bootstrap s0 = .ok ()
            /\ InitInvariant.check ∅ s0 = .ok () := by
  exact Proofs.Certificate.reachable_implies_initInvariant

/-- Witness: a singleton bootstrap has a reachable state. -/
theorem reachable_implies_initInvariant_witness
    : exists (bootstrap : Finset NodeID) (nodes : List NodeID) (s0 : Model.State),
        bootstrap.Nonempty /\ (Model.transitionSystem bootstrap nodes).Reachable s0 := by
  exact Proofs.Witnesses.reachable_implies_initInvariant_witness

/-- Causal queue ordering neither drops nor duplicates any group from the input queues. -/
theorem orderGroups_perm
    : forall (queues : Array (Array Group)),
        (orderGroups queues).toList.Perm (queues.toList.flatMap Array.toList) := by
  exact Proofs.OrderGroups.orderGroups_perm

/-- Witness: `orderGroups` merges nonempty multi-queue inputs. -/
theorem orderGroups_perm_witness
    : exists (queues : Array (Array Group)),
        queues.size = 2 /\ (orderGroups queues).size = 2 := by
  exact Proofs.Witnesses.orderGroups_perm_witness

end Consensus.MidTrace.Properties
