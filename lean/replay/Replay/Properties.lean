-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

module

public import Replay.Model
public import CCF.Execution

import Replay.Proofs.Upgrade

public section

namespace Replay.Properties

open Model

/-- An accepted proposal cannot collide with a live key checked by its version. -/
theorem fresh_keys {k : Nat} {s t : State} {a : Action} (h : submit k s a = some t)
    : a.proposal.sigKey ∉ s.legacy.map Proposal.sigKey
      ∧ (a.version ≠ .old → a.proposal.tbsKey ∉ s.v2.map Proposal.tbsKey) := by
  exact Proofs.fresh_keys h

theorem fresh_keys_witness
    : ∃ (k : Nat) (s t : State) (a : Action), submit k s a = some t := by
  exact Proofs.fresh_keys_witness

/-- After any number of further attempts, even a re-signed request from either
pre-cutover window is too old for any fixed window size. -/
theorem no_replay_after_cutover {s cut t : State} {p : Proposal} {k : Nat}
    {xs : List Action} (old : s.legacy ≠ []) (ok : submit k s ⟨.eight, p⟩ = some cut)
    (run : CCF.Execution.Run (transitionSystem k) cut xs t)
    : ∀ q ∈ s.legacy ++ s.v2,
        ∀ a : Action, a.proposal.createdAt ≤ q.createdAt → submit k t a = none := by
  exact Proofs.no_replay_after_cutover old ok run

theorem no_replay_after_cutover_witness
    : ∃ (s cut : State) (p : Proposal) (k : Nat),
        s.legacy ≠ []
        ∧ submit k s ⟨.eight, p⟩ = some cut
        ∧ CCF.Execution.Run (transitionSystem k) cut [] cut := by
  exact Proofs.no_replay_after_cutover_witness

end Replay.Properties
