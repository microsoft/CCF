-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.
import CftDriver

open CftDriver

-- Reproduces a permanent election stall caused by an unsigned reconfiguration,
-- involving a rollback on node 0:
--   1. Cluster [0, 1, 2] commits index 4 in term 2.
--   2. Node 0 appends [big_tx (5), sig (6)] (reducing entries_batch_size via
--      append_entries_size_limit) and cfg{3} (7). Node 3 receives only 1..6,
--      so node 3 has commit 4, last_txid 2.6, and no configuration naming it.
--   3. Nodes {1, 2} elect node 1 in term 3 (max committable 2.4).
--   4. Node 1 appends unsigned cfg{3}@3 (5), replicates 5 to nodes 0 and 2
--      (node 0 rolls back [5..7]@2 and adopts 3.5), and bumps node 3 to term 3
--      with an empty heartbeat while node 3 keeps 2.6.
--   5. Node 1 steps down via CheckQuorum (no ACK from node 3).
--   6. None of {0, 1, 2} can win re-election while unsigned cfg{3} is required
--      for election quorums, because node 3 denies pre-votes (2.6 > 2.4).
initialize scenario "unsigned_reconfig_stall_rollback" do
  let bigTx : Text := "".pushn 'x' 6000

  -- 1. Single-node startup on node 0: [cfg{0}@2 (1), sig@2 (2)]
  startNode 0
  replicate 2 [signature]
  assertCommitIdx 0 2

  -- 2. Trust [1, 2] and sign: [cfg{0,1,2}@2 (3), sig@2 (4)], commit 4 on all
  trustNodes 2 [1, 2]
  replicate 2 [signature]
  dispatchAll
  periodicAll 10
  dispatchAll
  periodicAll 10
  dispatchAll
  assertCommitIdx 0 4
  assertStateSync

  -- 3. On node 0, append [big_tx@2 (5), sig@2 (6)] so entries_batch_size stays
  --    at 6 on the next tick, and then append cfg{3}@2 (7).
  replicate 2 [bigTx]
  replicate 2 [signature]
  swapNodes 2 (retire := [0, 1, 2]) (trust := [3])
  assertLastTxid 0 "2.7"
  assertConfig 0 7 [3]

  -- 4. Deliver probe 0 -> 3 and NACK 3 -> 0, then tick node 0 to send
  --    AppendEntries and deliver only entries 1..6 to node 3 (dropping cfg{3}
  --    at index 7).
  dispatchSingle 0 3
  dispatchSingle 3 0
  periodicOne 0 10
  dropPendingTo 0 1
  dropPendingTo 0 2
  assertPending 0 3 2
  dispatchSingle 0 3
  dropPendingTo 0 3
  dropPendingTo 3 0
  assertCommitIdx 3 4
  assertLastTxid 3 "2.6"
  assertConfig 3 3 [0, 1, 2]
  assertAbsentConfig 3 7

  -- 5. Nodes {1, 2} elect node 1 in term 3 (node 1 has log 1..4, max
  --    committable 2.4).
  periodicOne 1 100
  dispatchAll
  assertDetail 1 "leadership_state" "Leader"
  assertDetail 1 "current_view" 3
  assertLastTxid 1 "2.4"
  assertDetail 0 "leadership_state" "Follower"
  assertDetail 0 "current_view" 3
  assertDetail 2 "leadership_state" "Follower"
  assertDetail 2 "current_view" 3

  -- 6. Node 1 appends unsigned cfg{3}@3 (5). Deliver its initial empty
  --    heartbeat to node 3 (bumping node 3 to term 3 while keeping 2.6), then
  --    replicate 3.5 to nodes 0 and 2 (rolling back [5..7]@2 on node 0).
  replicateNewConfiguration 3 [3]
  assertLastTxid 1 "3.5"
  assertConfig 1 5 [3]

  dispatchSingle 1 3
  dropPendingTo 3 1
  assertDetail 3 "leadership_state" "Follower"
  assertDetail 3 "current_view" 3
  assertLastTxid 3 "2.6"

  periodicOne 1 10
  dropPendingTo 1 3
  dispatchSingle 1 0
  dispatchSingle 1 2
  dispatchSingle 0 1
  dispatchSingle 2 1
  assertLastTxid 0 "3.5"
  assertConfig 0 5 [3]
  assertAbsentConfig 0 7
  assertLastTxid 2 "3.5"
  assertConfig 2 5 [3]

  -- 7. Node 1 hits CheckQuorum (no ACK from node 3) and steps down to Follower.
  periodicOne 1 100
  assertDetail 1 "leadership_state" "Follower"

  -- 8. Drop any pending AppendEntries from node 1 to node 3, drain remaining
  --    messages, and assert the stalled cluster state.
  dropPendingTo 1 3
  dispatchAll

  stateAll
  assertDetail 0 "leadership_state" "Follower"
  assertDetail 0 "current_view" 3
  assertLastTxid 0 "3.5"
  assertConfig 0 3 [0, 1, 2]
  assertConfig 0 5 [3]

  assertDetail 1 "leadership_state" "Follower"
  assertDetail 1 "current_view" 3
  assertLastTxid 1 "3.5"
  assertConfig 1 3 [0, 1, 2]
  assertConfig 1 5 [3]

  assertDetail 2 "leadership_state" "Follower"
  assertDetail 2 "current_view" 3
  assertLastTxid 2 "3.5"
  assertConfig 2 3 [0, 1, 2]
  assertConfig 2 5 [3]

  assertDetail 3 "leadership_state" "Follower"
  assertDetail 3 "current_view" 3
  assertLastTxid 3 "2.6"
  assertConfig 3 3 [0, 1, 2]
  assertAbsentConfig 3 5
  assertAbsentConfig 3 7

  -- 9. Attempt to elect a leader from {0, 1, 2}. On unmodified cft.h, unsigned
  --    cfg{3} blocks pre-vote (node 3 denies because 2.6 > 2.4) and
  --    finish/loopUntilSync fails with no primary. When election quorums only
  --    require signed configs, node 1 wins term 4, rolls back unsigned cfg{3},
  --    and syncs.
  periodicOne 1 100
  dispatchAll
