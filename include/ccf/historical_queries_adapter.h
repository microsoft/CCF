// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/endpoints/endpoint_context.h"
#include "ccf/historical_queries_interface.h"
#include "ccf/node_context.h"
#include "ccf/tx_id.h"
#include "ccf/tx_status.h"

namespace ccf::kv
{
  class Consensus;
}

namespace ccf::historical
{
  using HandleReadWriteHistoricalQuery =
    std::function<void(ccf::endpoints::EndpointContext& args, StatePtr state)>;

  using HandleReadOnlyHistoricalQuery = std::function<void(
    ccf::endpoints::ReadOnlyEndpointContext& args, StatePtr state)>;

  using HandleHistoricalQuery = HandleReadWriteHistoricalQuery;

  using CommandTxIDExtractor = std::function<std::optional<ccf::TxID>(
    endpoints::CommandEndpointContext& args)>;

  using ReadOnlyTxIDExtractor = std::function<std::optional<ccf::TxID>(
    endpoints::ReadOnlyEndpointContext& args)>;

  using TxIDExtractor =
    std::function<std::optional<ccf::TxID>(endpoints::EndpointContext& args)>;

  std::optional<ccf::TxID> txid_from_header(
    endpoints::CommandEndpointContext& args);

  enum class HistoricalQueryErrorCode : uint8_t
  {
    InternalError,
    TransactionPending,
    TransactionInvalid,
    TransactionIdMissing,
    TransactionPartiallyReady,
    Timeout,
    RetrievalFailed,
  };

  using ErrorHandler = std::function<void(
    HistoricalQueryErrorCode err,
    std::string reason,
    endpoints::EndpointContext& args)>;

  using ReadOnlyErrorHandler = std::function<void(
    HistoricalQueryErrorCode err,
    std::string reason,
    endpoints::ReadOnlyEndpointContext& args)>;

  void default_error_handler(
    HistoricalQueryErrorCode err,
    std::string reason,
    endpoints::CommandEndpointContext& args);

  enum class HistoricalTxStatus : uint8_t
  {
    Error,
    PendingOrUnknown,
    Invalid,
    Valid
  };

  using CheckHistoricalTxStatus = std::function<HistoricalTxStatus(
    ccf::View view, ccf::SeqNo seqno, std::string& error_reason)>;

  HistoricalTxStatus is_tx_committed_v2(
    ccf::kv::Consensus* consensus,
    ccf::View view,
    ccf::SeqNo seqno,
    std::string& error_reason);

  // Service identity endorsements attached to the receipt before calling the
  // handler. Each can delay or fail the request.
  enum class ReceiptEndorsements : uint8_t
  {
    None = 0,
    X509 = 1,
    COSE = 2,
    All = X509 | COSE
  };

  // Attaches all endorsements, see ReceiptEndorsements
  ccf::endpoints::ReadOnlyEndpointFunction read_only_adapter_v4(
    const HandleReadOnlyHistoricalQuery& f,
    ccf::AbstractNodeContext& node_context,
    const CheckHistoricalTxStatus& available,
    const ReadOnlyTxIDExtractor& extractor = txid_from_header,
    const ReadOnlyErrorHandler& ehandler = default_error_handler);

  ccf::endpoints::EndpointFunction read_write_adapter_v4(
    const HandleReadWriteHistoricalQuery& f,
    ccf::AbstractNodeContext& node_context,
    const CheckHistoricalTxStatus& available,
    const TxIDExtractor& extractor = txid_from_header,
    const ErrorHandler& ehandler = default_error_handler);

  ccf::endpoints::ReadOnlyEndpointFunction read_only_adapter_v5(
    const HandleReadOnlyHistoricalQuery& f,
    ccf::AbstractNodeContext& node_context,
    const CheckHistoricalTxStatus& available,
    ReceiptEndorsements endorsements,
    const ReadOnlyTxIDExtractor& extractor = txid_from_header,
    const ReadOnlyErrorHandler& ehandler = default_error_handler);

  /** Wait for a committed transaction and its receipt (without service
   * endorsements) on the original HTTP request. Register on a read-only
   * endpoint with forwarding disabled. On a cache miss CCF releases the
   * transaction, then re-authenticates and runs the adapter with a fresh
   * transaction on completion. The extractor must return the same TxID.
   * The error handler receives Timeout if the deadline expires, or
   * RetrievalFailed if the cache cannot return the requested state.
   * The timeout must be positive and at most one minute.
   */
  ccf::endpoints::ReadOnlyEndpointFunction deferred_read_only_adapter(
    const HandleReadOnlyHistoricalQuery& f,
    ccf::AbstractNodeContext& node_context,
    const CheckHistoricalTxStatus& available,
    std::chrono::milliseconds timeout,
    const ReadOnlyTxIDExtractor& extractor = txid_from_header,
    const ReadOnlyErrorHandler& ehandler = default_error_handler);

  ccf::endpoints::EndpointFunction read_write_adapter_v5(
    const HandleReadWriteHistoricalQuery& f,
    ccf::AbstractNodeContext& node_context,
    const CheckHistoricalTxStatus& available,
    ReceiptEndorsements endorsements,
    const TxIDExtractor& extractor = txid_from_header,
    const ErrorHandler& ehandler = default_error_handler);
}