-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.
import CftDriver

open CftDriver

-- Reproduces a permanent election stall caused by an unsigned reconfiguration,
-- with zero rollbacks on any node:
--   1. Node 0 starts in term 2, swaps {0} -> {1}, commits 4, and writes
--      retireConfirm{0} (5) + signature (6). Node 1 receives 5..6, while its
--      ACK(6) is held in flight.
--   2. Node 0 appends [big_tx (7), sig (8)] (triggering batch-size reduction
--      via append_entries_size_limit) and cfg{3} (9). Node 3 receives 1..8
--      (stopping before cfg{3} at 9), so node 3 has last_txid 2.8, commit 4,
--      and no configuration naming node 3.
--   3. Node 1's held ACK(6) arrives at node 0: node 0 commits 6, becomes
--      RetiredCommitted (no rollback), and nominates node 1.
--   4. Node 1 becomes Leader in term 3 (max committable 2.6, no rollback) and
--      appends unsigned cfg{3}@3 (7). Its initial empty heartbeat bumps node 3
--      to term 3 while node 3 retains 2.8.
--   5. Node 1 steps down via CheckQuorum (no ACK from node 3).
--   6. Node 1 cannot win re-election while unsigned cfg{3} is required for
--      election quorums, because node 3 denies its pre-vote (2.8 > 2.6).
initialize scenario "unsigned_reconfig_stall_no_rollback" do
  let bigTx : Text := "".pushn 'x' 6000

  -- 1. Single-node startup on node 0: [cfg{0}@2 (1), sig@2 (2)]
  startNode 0
  replicate 2 [signature]
  assertCommitIdx 0 2

  -- 2. Swap {0} -> {1} and sign: [cfg{1}@2 (3), sig@2 (4)], commit 4 on node 0
  swapNode 2 0 1
  replicate 2 [signature]
  dispatchAll
  periodicOne 0 10
  dispatchAll
  assertCommitIdx 0 4
  assertDetail 0 "retirement_phase" "Completed"
  assertDetail 0 "leadership_state" "Leader"
  assertConfig 1 3 [1]

  -- 3. Append retireConfirm{0}@2 (5) and sig@2 (6); replicate 5..6 to node 1
  --    (advancing node 1's commit to 4 and dropping {0}) while holding node
  --    1's ACK(6) in flight.
  cleanupNodes 2 [0]
  replicate 2 [signature]
  periodicOne 0 10
  dispatchSingle 0 1
  assertLastTxid 1 "2.6"
  assertCommitIdx 1 4
  assertAbsentConfig 1 1
  assertCommitIdx 0 4
  assertPending 1 0 1

  -- 4. On node 0, append [big_tx@2 (7), sig@2 (8)] so entries_batch_size
  --    stays at 8 on the next tick, then append cfg{3}@2 (9).
  replicate 2 [bigTx]
  replicate 2 [signature]
  swapNodes 2 (retire := [0, 1]) (trust := [3])
  assertLastTxid 0 "2.9"
  assertConfig 0 9 [3]

  -- 5. Deliver node 0's probe to node 3 and node 3's NACK to node 0, then
  --    tick node 0 to send AppendEntries and deliver only entries 1..8 to
  --    node 3 (dropping cfg{3} at index 9).
  dispatchSingle 0 3
  dispatchSingle 3 0
  periodicOne 0 10
  dropPendingTo 0 1
  assertPending 0 3 2
  dispatchSingle 0 3
  dropPendingTo 0 3
  dropPendingTo 3 0
  assertCommitIdx 3 4
  assertLastTxid 3 "2.8"
  assertConfig 3 3 [1]
  assertAbsentConfig 3 9

  -- 6. Deliver node 1's held ACK(6) to node 0: node 0 commits 6 and enters
  --    RetiredCommitted with zero rollback, nominating node 1.
  dispatchSingle 1 0
  assertCommitIdx 0 6
  assertLastTxid 0 "2.9"
  assertDetail 0 "leadership_state" "None"
  assertDetail 0 "retirement_phase" "RetiredCommitted"

  -- 7. Node 1 receives node 0's ProposeRequestVote and becomes Leader in
  --    term 3 with log 1..6 (max committable 2.6, zero rollback).
  dispatchSingle 0 1
  assertDetail 1 "leadership_state" "Leader"
  assertDetail 1 "current_view" 3
  assertLastTxid 1 "2.6"

  -- 8. Node 1 appends unsigned cfg{3}@3 (7); no signature follows.
  replicateNewConfiguration 3 [3]
  assertLastTxid 1 "3.7"
  assertConfig 1 7 [3]

  -- 9. Deliver node 1's initial empty heartbeat to node 3, bumping node 3 to
  --    term 3 while keeping node 3's log at 1..8 (2.8).
  dispatchSingle 1 3
  dropPendingTo 3 1
  assertDetail 3 "leadership_state" "Follower"
  assertDetail 3 "current_view" 3
  assertLastTxid 3 "2.8"

  -- 10. Node 1 hits CheckQuorum (no ACK from node 3) and steps down to Follower.
  periodicOne 1 100
  assertDetail 1 "leadership_state" "Follower"

  -- 11. Drop node 1's unsent AppendEntries (to node 0 and node 3) and drain
  --     any remaining messages.
  dropPending 1
  dispatchAll

  -- 12. Assert the stalled cluster state:
  --     - Node 0 is RetiredCommitted (None), no rollback (2.9)
  --     - Node 3 is Follower in term 3 at 2.8, absent config naming node 3
  --     - Node 1 is Follower in term 3 at 3.7 with unsigned config {7, [3]}
  stateAll
  assertDetail 0 "leadership_state" "None"
  assertDetail 0 "retirement_phase" "RetiredCommitted"
  assertLastTxid 0 "2.9"
  assertDetail 3 "leadership_state" "Follower"
  assertDetail 3 "current_view" 3
  assertLastTxid 3 "2.8"
  assertConfig 3 3 [1]
  assertAbsentConfig 3 7
  assertAbsentConfig 3 9
  assertDetail 1 "leadership_state" "Follower"
  assertDetail 1 "current_view" 3
  assertLastTxid 1 "3.7"
  assertConfig 1 3 [1]
  assertConfig 1 7 [3]

  -- 13. Attempt to elect node 1. On unmodified cft.h, unsigned cfg{3} blocks
  --     pre-vote (node 3 denies because 2.8 > 2.6) and finish/loopUntilSync
  --     fails with no primary. When election quorums only require signed
  --     configs, node 1 wins term 4, rolls back unsigned cfg{3}, and syncs.
  periodicOne 1 100
  dispatchAll
