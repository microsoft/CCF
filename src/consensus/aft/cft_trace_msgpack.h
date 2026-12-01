// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/entity_id.h"
#include "consensus/aft/cft_types.h"
#include "consensus/aft/impl/state.h"
#include "msgpack/serialization.h"
#include "tracing/trace.h"

#include <algorithm>
#include <list>

// Compact MessagePack wire keys for ccf.cft consensus trace records.
// Keep this table in sync with lean/consensus/Consensus/Replay/Trace.lean,
// lean/consistency/consistency/TraceValidation.lean, and
// tests/cft_model/ModelDriver.lean.
//
// Envelope (tracing/trace.h): pid, m_ts, msg
//
// Event (msg):
//   fn  = function              st  = state
//   pkt = packet                frm = from_node_id
//   to  = to_node_id            mi  = match_idx
//   si  = sent_idx              cfg = configurations
//   vw  = view                  sn  = seqno
//   gc  = globally_committable  id  = node_id
//   ret = retired_node_id       idx = idx
//   nds = nodes                 rid = rid
//
// State (st):
//   id  = node_id               vw  = current_view
//   li  = last_idx              ci  = commit_idx
//   ls  = leadership_state      ms  = membership_state
//   rp  = retirement_phase      ri  = retirement_idx
//   rci = retirement_committable_idx
//   rcd = retired_committed_idx
//   cis = committable_indices
//
// Packet (pkt):
//   msg = msg                   idx = idx
//   pi  = prev_idx              tm  = term
//   pt  = prev_term             lci = leader_commit_idx
//   toi = term_of_idx           cnv = contains_new_view
//   lli = last_log_idx          ok  = success
//   cmi = last_committable_idx  cmt = term_of_last_committable_idx
//   vg  = vote_granted
//
// Configuration (cfg[] / add_configuration):
//   idx = idx                   nds = nodes
//   rid = rid                   adr = address (inside nds[node_id])

namespace aft
{
  inline void write_msgpack(
    std::vector<uint8_t>& out, const AppendEntries& value)
  {
    ccf::msgpack::write_map(
      out,
      "msg",
      value.msg,
      "idx",
      value.idx,
      "pi",
      value.prev_idx,
      "tm",
      value.term,
      "pt",
      value.prev_term,
      "lci",
      value.leader_commit_idx,
      "toi",
      value.term_of_idx,
      "cnv",
      value.contains_new_view);
  }

  inline void write_msgpack(
    std::vector<uint8_t>& out, const AppendEntriesResponse& value)
  {
    ccf::msgpack::write_map(
      out,
      "msg",
      value.msg,
      "tm",
      value.term,
      "lli",
      value.last_log_idx,
      "ok",
      value.success);
  }

  inline void write_msgpack(std::vector<uint8_t>& out, const RequestVote& value)
  {
    ccf::msgpack::write_map(
      out,
      "msg",
      value.msg,
      "tm",
      value.term,
      "cmi",
      value.last_committable_idx,
      "cmt",
      value.term_of_last_committable_idx);
  }

  inline void write_msgpack(
    std::vector<uint8_t>& out, const RequestPreVote& value)
  {
    ccf::msgpack::write_map(
      out,
      "msg",
      value.msg,
      "tm",
      value.term,
      "cmi",
      value.last_committable_idx,
      "cmt",
      value.term_of_last_committable_idx);
  }

  inline void write_msgpack(
    std::vector<uint8_t>& out, const RequestVoteResponse& value)
  {
    ccf::msgpack::write_map(
      out, "msg", value.msg, "tm", value.term, "vg", value.vote_granted);
  }

  inline void write_msgpack(
    std::vector<uint8_t>& out, const RequestPreVoteResponse& value)
  {
    ccf::msgpack::write_map(
      out, "msg", value.msg, "tm", value.term, "vg", value.vote_granted);
  }

  inline void write_msgpack(
    std::vector<uint8_t>& out, const ProposeRequestVote& value)
  {
    ccf::msgpack::write_map(out, "msg", value.msg, "tm", value.term);
  }

  inline void write_msgpack(std::vector<uint8_t>& out, const State& state)
  {
    using namespace ccf::msgpack;
    using ccf::msgpack::write_msgpack;
    write_map_header(
      out,
      7 + static_cast<uint32_t>(state.retirement_phase.has_value()) +
        static_cast<uint32_t>(state.retirement_idx.has_value()) +
        static_cast<uint32_t>(state.retirement_committable_idx.has_value()) +
        static_cast<uint32_t>(state.retired_committed_idx.has_value()));
    write_str(out, "id");
    write_msgpack(out, state.node_id.value());
    write_str(out, "vw");
    write_msgpack(out, state.current_view);
    write_str(out, "li");
    write_msgpack(out, state.last_idx);
    write_str(out, "ci");
    write_msgpack(out, state.commit_idx);
    write_str(out, "ls");
    write_msgpack(out, state.leadership_state.load());
    write_str(out, "ms");
    write_msgpack(out, state.membership_state);
    if (state.retirement_phase.has_value())
    {
      write_str(out, "rp");
      write_msgpack(out, *state.retirement_phase);
    }
    if (state.retirement_idx.has_value())
    {
      write_str(out, "ri");
      write_msgpack(out, *state.retirement_idx);
    }
    if (state.retirement_committable_idx.has_value())
    {
      write_str(out, "rci");
      write_msgpack(out, *state.retirement_committable_idx);
    }
    if (state.retired_committed_idx.has_value())
    {
      write_str(out, "rcd");
      write_msgpack(out, *state.retired_committed_idx);
    }
    write_str(out, "cis");
    const auto count = static_cast<uint32_t>(
      std::min<size_t>(state.committable_indices.size(), 2));
    write_array_header(out, count);
    if (count > 0)
    {
      write_msgpack(out, state.committable_indices.front());
    }
    if (count > 1)
    {
      write_msgpack(out, state.committable_indices.back());
    }
  }
}

namespace ccf::kv
{
  inline void write_msgpack(
    std::vector<uint8_t>& out, const Configuration::Nodes& nodes)
  {
    msgpack::write_map_header(out, msgpack::container_size(nodes.size()));
    for (const auto& [node_id, node_info] : nodes)
    {
      msgpack::write_str(out, node_id.value());
      msgpack::write_map_header(out, 1);
      msgpack::write_str(out, "adr");
      msgpack::write_str(
        out, ccf::make_net_address(node_info.hostname, node_info.port));
    }
  }

  inline void write_msgpack(
    std::vector<uint8_t>& out, const Configuration& value)
  {
    msgpack::write_map(
      out, "idx", value.idx, "nds", value.nodes, "rid", value.rid);
  }

  inline void write_msgpack(
    std::vector<uint8_t>& out, const std::list<Configuration>& configurations)
  {
    msgpack::write_array_header(
      out, msgpack::container_size(configurations.size()));
    for (const auto& configuration : configurations)
    {
      write_msgpack(out, configuration);
    }
  }
}

namespace aft::trace
{
  constexpr std::string_view cft_trace_tag = "ccf.cft";

  template <typename... Args>
  inline void emit_cft_event(std::string_view fn, const Args&... args)
  {
    ccf::tracing::emit(cft_trace_tag, "fn", fn, args...);
  }

  inline void send_append_entries(
    const auto& state,
    const auto& packet,
    const auto& to_node_id,
    const auto& match_idx,
    const auto& sent_idx)
  {
    emit_cft_event(
      "send_append_entries",
      "st",
      state,
      "pkt",
      packet,
      "to",
      to_node_id,
      "mi",
      match_idx,
      "si",
      sent_idx);
  }

  inline void recv_append_entries_response(
    const auto& state,
    const auto& packet,
    const auto& from_node_id,
    const auto& match_idx,
    const auto& sent_idx)
  {
    emit_cft_event(
      "recv_append_entries_response",
      "st",
      state,
      "pkt",
      packet,
      "frm",
      from_node_id,
      "mi",
      match_idx,
      "si",
      sent_idx);
  }

  inline void recv_append_entries(
    const auto& state, const auto& packet, const auto& from_node_id)
  {
    emit_cft_event(
      "recv_append_entries", "st", state, "pkt", packet, "frm", from_node_id);
  }

  inline void execute_append_entries_sync(
    const auto& state, const auto& from_node_id)
  {
    emit_cft_event(
      "execute_append_entries_sync", "st", state, "frm", from_node_id);
  }

  inline void send_append_entries_response(
    const auto& state, const auto& packet, const auto& to_node_id)
  {
    emit_cft_event(
      "send_append_entries_response",
      "st",
      state,
      "pkt",
      packet,
      "to",
      to_node_id);
  }

  inline void send_request_vote(
    const auto& state, const auto& packet, const auto& to_node_id)
  {
    emit_cft_event(
      "send_request_vote", "st", state, "pkt", packet, "to", to_node_id);
  }

  inline void send_request_vote_response(
    const auto& state, const auto& packet, const auto& to_node_id)
  {
    emit_cft_event(
      "send_request_vote_response",
      "st",
      state,
      "pkt",
      packet,
      "to",
      to_node_id);
  }

  inline void recv_request_vote(
    const auto& state, const auto& packet, const auto& from_node_id)
  {
    emit_cft_event(
      "recv_request_vote", "st", state, "pkt", packet, "frm", from_node_id);
  }

  inline void recv_request_vote_response(
    const auto& state, const auto& packet, const auto& from_node_id)
  {
    emit_cft_event(
      "recv_request_vote_response",
      "st",
      state,
      "pkt",
      packet,
      "frm",
      from_node_id);
  }

  inline void send_propose_request_vote(
    const auto& state, const auto& packet, const auto& to_node_id)
  {
    emit_cft_event(
      "send_propose_request_vote",
      "st",
      state,
      "pkt",
      packet,
      "to",
      to_node_id);
  }

  inline void recv_propose_request_vote(
    const auto& state, const auto& packet, const auto& from_node_id)
  {
    emit_cft_event(
      "recv_propose_request_vote",
      "st",
      state,
      "pkt",
      packet,
      "frm",
      from_node_id);
  }

  inline void tick(const auto& state)
  {
    emit_cft_event("tick", "st", state);
  }

  inline void become_pre_vote_candidate(
    const auto& state, const auto& configurations)
  {
    emit_cft_event(
      "become_pre_vote_candidate", "st", state, "cfg", configurations);
  }

  inline void become_candidate(const auto& state, const auto& configurations)
  {
    emit_cft_event("become_candidate", "st", state, "cfg", configurations);
  }

  inline void become_leader(const auto& state, const auto& configurations)
  {
    emit_cft_event("become_leader", "st", state, "cfg", configurations);
  }

  inline void become_follower(const auto& state, const auto& configurations)
  {
    emit_cft_event("become_follower", "st", state, "cfg", configurations);
  }

  inline void nomination(const auto& state)
  {
    emit_cft_event("nomination", "st", state);
  }

  inline void step_down_and_nominate_successor(
    const auto& state, const auto& configurations, const auto& to_node_id)
  {
    emit_cft_event(
      "step_down_and_nominate_successor",
      "st",
      state,
      "cfg",
      configurations,
      "to",
      to_node_id);
  }

  inline void replicate_entry(
    const auto& state,
    const auto& view,
    const auto& seqno,
    const auto& globally_committable)
  {
    emit_cft_event(
      "replicate_entry",
      "st",
      state,
      "vw",
      view,
      "sn",
      seqno,
      "gc",
      globally_committable);
  }

  inline void retired_committed_tx(
    const auto& node_id, const auto& seqno, const auto& retired_node_id)
  {
    emit_cft_event(
      "retired_committed_tx",
      "id",
      node_id,
      "sn",
      seqno,
      "ret",
      retired_node_id);
  }

  inline void init_as_backup(
    const auto& state, const auto& seqno, const auto& view)
  {
    emit_cft_event("init_as_backup", "st", state, "sn", seqno, "vw", view);
  }

  inline void batch_flush(const auto& state)
  {
    emit_cft_event("batch_flush", "st", state);
  }

  inline void replicate(const auto& state)
  {
    emit_cft_event("replicate", "st", state);
  }

  inline void add_configuration(
    const auto& state,
    const auto& configurations,
    const auto& idx,
    const auto& nodes,
    const auto& rid)
  {
    emit_cft_event(
      "add_configuration",
      "st",
      state,
      "cfg",
      configurations,
      "idx",
      idx,
      "nds",
      nodes,
      "rid",
      rid);
  }

  inline void commit(
    const auto& state, const auto& idx, const auto& configurations)
  {
    emit_cft_event("commit", "st", state, "idx", idx, "cfg", configurations);
  }

  inline void drop_pending_to(
    const auto& state,
    const auto& from_node_id,
    const auto& to_node_id,
    const auto& packet)
  {
    emit_cft_event(
      "drop_pending_to",
      "st",
      state,
      "frm",
      from_node_id,
      "to",
      to_node_id,
      "pkt",
      packet);
  }
}
