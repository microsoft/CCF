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

// Compact MessagePack wire keys for ccf.cft consensus traces.
// Keep in sync with lean/consensus/Consensus/Replay/Trace.lean,
// lean/consistency/consistency/TraceValidation.lean, and
// tests/cft_model/ModelDriver.lean.
//
// Event (msg) key legend (packet, state, and config mappings are inline below):
//   fn  = function              st  = state
//   pkt = packet                frm = from_node_id
//   to  = to_node_id            mi  = match_idx
//   si  = sent_idx              cfg = configurations
//   vw  = view                  sn  = seqno
//   gc  = globally_committable  id  = node_id
//   ret = retired_node_id       nds = nodes
//   th  = term_history

namespace aft
{
  DECLARE_MSGPACK_TYPE(AppendEntries);
  DECLARE_MSGPACK_FIELDS_WITH_RENAMES(
    AppendEntries,
    msg,
    "msg",
    idx,
    "idx",
    prev_idx,
    "pi",
    term,
    "tm",
    prev_term,
    "pt",
    leader_commit_idx,
    "lci",
    term_of_idx,
    "toi",
    contains_new_view,
    "cnv");

  DECLARE_MSGPACK_TYPE(AppendEntriesResponse);
  DECLARE_MSGPACK_FIELDS_WITH_RENAMES(
    AppendEntriesResponse,
    msg,
    "msg",
    term,
    "tm",
    last_log_idx,
    "lli",
    success,
    "ok");

  DECLARE_MSGPACK_TYPE(RequestVote);
  DECLARE_MSGPACK_FIELDS_WITH_RENAMES(
    RequestVote,
    msg,
    "msg",
    term,
    "tm",
    last_committable_idx,
    "cmi",
    term_of_last_committable_idx,
    "cmt");

  DECLARE_MSGPACK_TYPE(RequestPreVote);
  DECLARE_MSGPACK_FIELDS_WITH_RENAMES(
    RequestPreVote,
    msg,
    "msg",
    term,
    "tm",
    last_committable_idx,
    "cmi",
    term_of_last_committable_idx,
    "cmt");

  DECLARE_MSGPACK_TYPE(RequestVoteResponse);
  DECLARE_MSGPACK_FIELDS_WITH_RENAMES(
    RequestVoteResponse, msg, "msg", term, "tm", vote_granted, "vg");

  DECLARE_MSGPACK_TYPE(RequestPreVoteResponse);
  DECLARE_MSGPACK_FIELDS_WITH_RENAMES(
    RequestPreVoteResponse, msg, "msg", term, "tm", vote_granted, "vg");

  DECLARE_MSGPACK_TYPE(ProposeRequestVote);
  DECLARE_MSGPACK_FIELDS_WITH_RENAMES(
    ProposeRequestVote, msg, "msg", term, "tm");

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

  DECLARE_MSGPACK_TYPE(Configuration);
  DECLARE_MSGPACK_FIELDS_WITH_RENAMES(
    Configuration, idx, "idx", nodes, "nds", rid, "rid");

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

namespace aft
{
  /// The first seqno of each view, as `init_as_backup` takes it.
  struct TermHistory
  {
    const std::vector<Index>& term_history;
  };

  inline void write_msgpack(
    std::vector<uint8_t>& out, const TermHistory& history)
  {
    ccf::msgpack::write_array_header(
      out, ccf::msgpack::container_size(history.term_history.size()));
    for (const auto seqno : history.term_history)
    {
      ccf::msgpack::write_msgpack(out, seqno);
    }
  }
}

namespace aft::trace
{
  constexpr std::string_view cft_trace_tag = "ccf.cft";

#define DECLARE_CFT_EVENT(NAME, ...) \
  DECLARE_TRACE_EVENT_WITH_KEY( \
    NAME, cft_trace_tag, "fn" __VA_OPT__(, ) __VA_ARGS__)

  DECLARE_CFT_EVENT(send_append_entries, st, pkt, to, mi, si);
  DECLARE_CFT_EVENT(recv_append_entries_response, st, pkt, frm, mi, si);
  DECLARE_CFT_EVENT(recv_append_entries, st, pkt, frm);
  DECLARE_CFT_EVENT(execute_append_entries_sync, st, frm, vw, sn, gc);
  DECLARE_CFT_EVENT(send_append_entries_response, st, pkt, to);
  DECLARE_CFT_EVENT(send_request_vote, st, pkt, to);
  DECLARE_CFT_EVENT(send_request_vote_response, st, pkt, to);
  DECLARE_CFT_EVENT(recv_request_vote, st, pkt, frm);
  DECLARE_CFT_EVENT(recv_request_vote_response, st, pkt, frm);
  DECLARE_CFT_EVENT(send_propose_request_vote, st, pkt, to);
  DECLARE_CFT_EVENT(recv_propose_request_vote, st, pkt, frm);
  DECLARE_CFT_EVENT(tick, st);
  DECLARE_CFT_EVENT(become_pre_vote_candidate, st, cfg);
  DECLARE_CFT_EVENT(become_candidate, st, cfg);
  DECLARE_CFT_EVENT(become_leader, st, cfg);
  DECLARE_CFT_EVENT(become_follower, st, cfg);
  DECLARE_CFT_EVENT(nomination, st);
  DECLARE_CFT_EVENT(step_down_and_nominate_successor, st, cfg, to);
  DECLARE_CFT_EVENT(replicate_entry, st, vw, sn, gc);
  DECLARE_CFT_EVENT(retired_committed_tx, id, sn, ret);
  DECLARE_CFT_EVENT(init_as_backup, st, sn, vw, th);
  DECLARE_CFT_EVENT(batch_flush, st);
  DECLARE_CFT_EVENT(replicate, st);
  DECLARE_CFT_EVENT(add_configuration, st, cfg, idx, nds, rid);
  DECLARE_CFT_EVENT(commit, st, idx, cfg);
  DECLARE_CFT_EVENT(drop_pending_to, st, frm, to, pkt);

#undef DECLARE_CFT_EVENT
}
