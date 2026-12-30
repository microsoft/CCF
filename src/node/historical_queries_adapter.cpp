// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

#include "ccf/historical_queries_adapter.h"

#include "ccf/crypto/cose.h"
#include "ccf/endpoint_registry.h"
#include "ccf/historical_queries_utils.h"
#include "ccf/rpc_context.h"
#include "ccf/service/tables/service.h"
#include "crypto/cose.h"
#include "endpoints/rpc_context_impl.h"
#include "kv/kv_types.h"
#include "node/deferred_historical_query.h"
#include "node/historical_queries.h"
#include "node/rpc/network_identity_subsystem.h"
#include "node/signature_cache_interface.h"
#include "node/tx_receipt_impl.h"
#include "tasks/task_system.h"

#include <cstdio>
#include <tuple>

namespace ccf
{
  nlohmann::json describe_receipt_v1(const TxReceiptImpl& receipt)
  {
    // Legacy JSON format, retained for compatibility
    nlohmann::json out = nlohmann::json::object();

    if (!receipt.signature.has_value())
    {
      throw std::logic_error("describe_receipt_v1 requires a raw signature TX");
    }
    out["signature"] = ccf::ds::b64_from_raw(receipt.signature.value());

    auto proof = nlohmann::json::array();
    if (receipt.path != nullptr)
    {
      for (const auto& node : *receipt.path)
      {
        auto n = nlohmann::json::object();
        if (node.direction == ccf::HistoryTree::Path::Direction::PATH_LEFT)
        {
          n["left"] = node.hash.to_string();
        }
        else
        {
          n["right"] = node.hash.to_string();
        }
        proof.emplace_back(std::move(n));
      }
    }
    out["proof"] = proof;

    out["node_id"] = receipt.node_id;

    if (receipt.node_cert.has_value())
    {
      out["cert"] = receipt.node_cert->str();
    }

    if (receipt.path == nullptr)
    {
      // Signature transaction
      if (!receipt.root.has_value())
      {
        throw std::logic_error(
          "describe_receipt_v1 requires root to be set for a raw signature TX");
      }
      out["leaf"] = receipt.root.value().to_string();
    }
    else if (!receipt.commit_evidence.has_value())
    {
      if (receipt.write_set_digest.has_value())
      {
        out["leaf"] = receipt.write_set_digest->hex_str();
      }
    }
    else
    {
      auto leaf_components = nlohmann::json::object();
      if (receipt.write_set_digest.has_value())
      {
        leaf_components["write_set_digest"] =
          receipt.write_set_digest->hex_str();
      }

      if (receipt.commit_evidence.has_value())
      {
        leaf_components["commit_evidence"] = receipt.commit_evidence.value();
      }

      if (!receipt.claims_digest.empty())
      {
        leaf_components["claims_digest"] =
          receipt.claims_digest.value().hex_str();
      }
      out["leaf_components"] = leaf_components;
    }

    if (receipt.service_endorsements.has_value())
    {
      out["service_endorsements"] = receipt.service_endorsements;
    }

    return out;
  }

  ccf::ReceiptPtr describe_receipt_v2(const TxReceiptImpl& in)
  {
    ccf::ReceiptPtr receipt = nullptr;

    if (in.path != nullptr && in.commit_evidence.has_value())
    {
      auto proof_receipt = std::make_shared<ProofReceipt>();

      proof_receipt->proof.reserve(in.path->size());
      for (const auto& node : *in.path)
      {
        const auto direction =
          node.direction == ccf::HistoryTree::Path::Direction::PATH_LEFT ?
          ccf::ProofReceipt::ProofStep::Direction::Left :
          ccf::ProofReceipt::ProofStep::Direction::Right;
        const auto hash = ccf::crypto::Sha256Hash::from_span(
          std::span<const uint8_t, ccf::ClaimsDigest::Digest::SIZE>(
            node.hash.bytes, sizeof(node.hash.bytes)));
        proof_receipt->proof.push_back({direction, hash});
      }

      if (in.write_set_digest.has_value())
      {
        proof_receipt->leaf_components.write_set_digest =
          in.write_set_digest.value();
      }

      if (in.commit_evidence.has_value())
      {
        proof_receipt->leaf_components.commit_evidence =
          in.commit_evidence.value();
      }

      if (!in.claims_digest.empty())
      {
        proof_receipt->leaf_components.claims_digest = in.claims_digest;
      }

      receipt = proof_receipt;
    }
    else
    {
      // Signature transaction

      auto sig_receipt = std::make_shared<SignatureReceipt>();
      if (in.root.has_value())
      {
        sig_receipt->signed_root = ccf::crypto::Sha256Hash::from_span(
          std::span<const uint8_t, ccf::ClaimsDigest::Digest::SIZE>(
            in.root.value().bytes, sizeof(in.root.value().bytes)));
      }
      receipt = sig_receipt;
    }

    auto& out = *receipt;

    if (in.signature.has_value())
    {
      out.signature = in.signature.value();
    }

    out.node_id = in.node_id;

    if (in.node_cert.has_value())
    {
      out.cert = in.node_cert.value();
    }

    if (in.service_endorsements.has_value())
    {
      out.service_endorsements = in.service_endorsements.value();
    }

    return receipt;
  }

  std::optional<std::vector<uint8_t>> describe_merkle_proof_v1(
    const TxReceiptImpl& receipt)
  {
    if (!receipt.commit_evidence)
    {
      LOG_DEBUG_FMT("Merkle proof is missing commit evidence");
      return std::nullopt;
    }

    if (!receipt.write_set_digest)
    {
      LOG_DEBUG_FMT("Merkle proof is missing write set digest");
      return std::nullopt;
    }

    if (!receipt.path)
    {
      LOG_DEBUG_FMT("Merkle proof is missing path");
      return std::nullopt;
    }

    return encode_merkle_proof(
      receipt.write_set_digest.value(),
      receipt.commit_evidence.value(),
      receipt.claims_digest.value(),
      *receipt.path);
  }

  std::optional<SerialisedCoseEndorsements> describe_cose_endorsements_v1(
    const TxReceiptImpl& receipt)
  {
    return describe_cose_endorsements_v2(receipt, IdentityType::CLASSICAL);
  }

  std::optional<SerialisedCoseSignature> describe_cose_signature_v1(
    const TxReceiptImpl& receipt)
  {
    return describe_cose_signature_v2(receipt, IdentityType::CLASSICAL);
  }

  std::optional<SerialisedCoseReceipt> describe_cose_receipt_v1(
    const TxReceiptImpl& receipt)
  {
    return describe_cose_receipt_v2(receipt, IdentityType::CLASSICAL);
  }

  std::optional<SerialisedCoseEndorsements> describe_cose_endorsements_v2(
    const TxReceiptImpl& receipt, IdentityType identity_type)
  {
    const auto endorsements = receipt.cose_endorsements.find(identity_type);
    if (endorsements == receipt.cose_endorsements.end())
    {
      return std::nullopt;
    }
    return endorsements->second;
  }

  std::optional<SerialisedCoseSignature> describe_cose_signature_v2(
    const TxReceiptImpl& receipt, IdentityType identity_type)
  {
    const auto signature = receipt.cose_signatures.find(identity_type);
    if (signature == receipt.cose_signatures.end())
    {
      return std::nullopt;
    }
    return signature->second;
  }

  std::optional<SerialisedCoseReceipt> describe_cose_receipt_v2(
    const TxReceiptImpl& receipt, IdentityType identity_type)
  {
    auto signature = describe_cose_signature_v2(receipt, identity_type);
    if (!signature.has_value())
    {
      return std::nullopt;
    }
    auto proof = describe_merkle_proof_v1(receipt);
    if (!proof.has_value())
    {
      return std::nullopt;
    }

    auto inclusion_proof =
      ccf::cose::edit::pos::AtKey{ccf::cose::header::iana::INCLUSION_PROOFS};
    ccf::cose::edit::desc::Value desc{
      .position = inclusion_proof,
      .key = ccf::cose::header::iana::VDP,
      .value = *proof};

    return ccf::cose::edit::set_unprotected_header(*signature, desc);
  }
}

namespace ccf::endpoints
{
  TxReceiptImplPtr build_receipt_for_committed_tx(
    ccf::AbstractNodeContext& context, CommittedTxInfo& info)
  {
    if (info.commit_evidence.empty())
    {
      info.rpc_ctx->set_error(
        HTTP_STATUS_INTERNAL_SERVER_ERROR,
        ccf::errors::InternalError,
        std::format(
          "Cannot construct receipt for TxID {}: transaction produced no "
          "write set (read-only transactions do not have receipts)",
          info.tx_id.to_str()));
      return nullptr;
    }

    auto sig_cache = context.get_subsystem<ccf::SignatureCacheInterface>();
    if (sig_cache == nullptr)
    {
      info.rpc_ctx->set_error(
        HTTP_STATUS_INTERNAL_SERVER_ERROR,
        ccf::errors::InternalError,
        "SignatureCacheInterface subsystem is not installed");
      return nullptr;
    }

    auto cached_sig = sig_cache->get_signature_for(info.tx_id.seqno);
    if (!cached_sig.has_value())
    {
      info.rpc_ctx->set_error(
        HTTP_STATUS_INTERNAL_SERVER_ERROR,
        ccf::errors::InternalError,
        std::format(
          "No cached signature found covering TxID {}", info.tx_id.to_str()));
      return nullptr;
    }

    // Reconstruct merkle tree from the cached serialised tree and
    // extract a proof for this specific seqno
    ccf::MerkleTreeHistory tree(cached_sig->serialised_tree);
    if (!tree.in_range(info.tx_id.seqno))
    {
      info.rpc_ctx->set_error(
        HTTP_STATUS_INTERNAL_SERVER_ERROR,
        ccf::errors::InternalError,
        std::format(
          "Seqno {} is not in range of cached signature tree",
          info.tx_id.seqno));
      return nullptr;
    }
    auto proof = tree.get_proof(info.tx_id.seqno);

    std::optional<std::vector<uint8_t>> sig;
    std::optional<ccf::crypto::Pem> cert;
    NodeId node{};

    if (cached_sig->sig)
    {
      sig = cached_sig->sig->sig;
      cert = cached_sig->sig->cert;
      node = cached_sig->sig->node;
    }

    return std::make_shared<TxReceiptImpl>(
      sig,
      cached_sig->cose_signatures,
      proof.get_root(),
      proof.get_path(),
      node,
      cert,
      info.write_set_digest,
      info.commit_evidence,
      info.claims_digest);
  }
}

namespace ccf::historical
{
  DeferredQuery::DeferredQuery(
    std::shared_ptr<StateCache> cache_,
    TxID target_,
    std::chrono::milliseconds timeout_) :
    cache(std::move(cache_)),
    deadline(tasks::get_main_job_board().get_current_time() + timeout_),
    target(target_)
  {
    static std::atomic<RequestHandle> next_handle = 0;
    handle = next_handle++;
  }

  DeferredQuery::~DeferredQuery()
  {
    try
    {
      cache->StateCacheImpl::drop_cached_states(
        {RequestNamespace::Deferred, handle});
    }
    catch (const std::bad_alloc&)
    {
      // Formatting a log message can itself allocate. The cache still has
      // its expiry entry if queuing released stores ran out of memory.
      std::ignore =
        std::fputs("Out of memory releasing historical query\n", stderr);
    }
    catch (const std::logic_error& e)
    {
      LOG_FAIL_FMT(
        "Failed to release historical query {}: {}", handle, e.what());
    }
  }

  std::chrono::milliseconds DeferredQuery::next_check() const
  {
    using namespace std::chrono_literals;
    const auto remaining =
      deadline - tasks::get_main_job_board().get_current_time();
    return std::clamp(remaining, 0ms, 10ms);
  }

  bool DeferredQuery::ready()
  {
    // The frontend can retry the endpoint both before and after the wait.
    if (complete)
    {
      return true;
    }
    // If expired, the lookup must see every receipt installed before the
    // deadline. Never decide to time out from a pre-deadline cache snapshot.
    const bool expired =
      tasks::get_main_job_board().get_current_time() >= deadline;
    auto result =
      cache->poll_deferred(handle, target.seqno, deadline, result_on_removal);
    if (result.has_value() && !*result && !expired)
    {
      return false;
    }
    complete = true;
    state = result.value_or(nullptr);
    timed_out = result.has_value() && !state;
    return true;
  }

  std::optional<ccf::TxID> txid_from_header(
    endpoints::CommandEndpointContext& args)
  {
    const auto tx_id_header =
      args.rpc_ctx->get_request_header(http::headers::CCF_TX_ID);
    if (!tx_id_header.has_value())
    {
      args.rpc_ctx->set_error(
        HTTP_STATUS_BAD_REQUEST,
        ccf::errors::MissingRequiredHeader,
        std::format(
          "Historical query is missing '{}' header.",
          http::headers::CCF_TX_ID));
      return std::nullopt;
    }

    const auto tx_id_opt = ccf::TxID::from_str(tx_id_header.value());
    if (!tx_id_opt.has_value())
    {
      args.rpc_ctx->set_error(
        HTTP_STATUS_BAD_REQUEST,
        ccf::errors::InvalidHeaderValue,
        std::format(
          "The value '{}' in header '{}' could not be converted to a valid "
          "Tx ID.",
          tx_id_header.value(),
          http::headers::CCF_TX_ID));
      return std::nullopt;
    }

    return tx_id_opt;
  }

  void default_error_handler(
    HistoricalQueryErrorCode err,
    std::string reason,
    endpoints::CommandEndpointContext& args)
  {
    switch (err)
    {
      case HistoricalQueryErrorCode::InternalError:
      {
        args.rpc_ctx->set_error(
          HTTP_STATUS_INTERNAL_SERVER_ERROR,
          ccf::errors::TransactionPendingOrUnknown,
          std::move(reason));
        break;
      }
      case HistoricalQueryErrorCode::TransactionPending:
      {
        args.rpc_ctx->set_response_header(
          http::headers::CACHE_CONTROL, "no-cache");
        args.rpc_ctx->set_error(
          HTTP_STATUS_NOT_FOUND,
          ccf::errors::TransactionPendingOrUnknown,
          std::move(reason));
        break;
      }
      case HistoricalQueryErrorCode::TransactionInvalid:
      case HistoricalQueryErrorCode::TransactionIdMissing:
      {
        args.rpc_ctx->set_error(
          HTTP_STATUS_NOT_FOUND,
          ccf::errors::TransactionInvalid,
          std::move(reason));
        break;
      }
      case HistoricalQueryErrorCode::TransactionPartiallyReady:
      {
        args.rpc_ctx->set_response_status(HTTP_STATUS_ACCEPTED);
        constexpr size_t retry_after_seconds = 3;
        args.rpc_ctx->set_response_header(
          http::headers::RETRY_AFTER, retry_after_seconds);
        args.rpc_ctx->set_response_header(
          http::headers::CONTENT_TYPE, http::headervalues::contenttype::TEXT);
        args.rpc_ctx->set_response_body(std::move(reason));
        break;
      }
      case HistoricalQueryErrorCode::Timeout:
      {
        args.rpc_ctx->set_error(
          HTTP_STATUS_GATEWAY_TIMEOUT,
          ccf::errors::HistoricalQueryTimeout,
          std::move(reason));
        break;
      }
      case HistoricalQueryErrorCode::RetrievalFailed:
      {
        args.rpc_ctx->set_error(
          HTTP_STATUS_INTERNAL_SERVER_ERROR,
          ccf::errors::HistoricalQueryFailed,
          std::move(reason));
        break;
      }
      default:
      {
        LOG_FAIL_FMT(
          "Unexpected historical query error {}", std::to_underlying(err));
      }
    }
  }

  HistoricalTxStatus is_tx_committed_v2(
    ccf::kv::Consensus* consensus,
    ccf::View view,
    ccf::SeqNo seqno,
    std::string& error_reason)
  {
    if (consensus == nullptr)
    {
      error_reason = "Node is not fully configured";
      return HistoricalTxStatus::Error;
    }

    const auto tx_status = consensus->evaluate_tx_status(view, seqno);

    switch (tx_status)
    {
      case ccf::TxStatus::Unknown:
      case ccf::TxStatus::Pending:
      {
        error_reason = std::format(
          "Only committed transactions can be queried. Transaction {}.{} "
          "is "
          "{}",
          view,
          seqno,
          ccf::tx_status_to_str(tx_status));
        return HistoricalTxStatus::PendingOrUnknown;
      }
      case ccf::TxStatus::Invalid:
      {
        error_reason = std::format(
          "Only committed transactions can be queried. Transaction {}.{} "
          "is "
          "{}",
          view,
          seqno,
          ccf::tx_status_to_str(tx_status));
        return HistoricalTxStatus::Invalid;
      }
      case ccf::TxStatus::Committed:
      {
      }
    }

    return HistoricalTxStatus::Valid;
  }

  namespace
  {
    template <
      class TQueryHandler,
      class TEndpointFunction,
      class TEndpointContext,
      class TTxIDExtractor,
      class TErrorHandler>
    TEndpointFunction _adapter_v5(
      const TQueryHandler& f,
      ccf::AbstractNodeContext& node_context,
      const CheckHistoricalTxStatus& available,
      const TTxIDExtractor& extractor,
      const TErrorHandler& ehandler,
      ReceiptEndorsements endorsements,
      std::optional<std::chrono::milliseconds> timeout = std::nullopt)
    {
      const auto requested = [endorsements](ReceiptEndorsements kind) {
        return (std::to_underlying(endorsements) & std::to_underlying(kind)) !=
          0;
      };
      const auto x509_endorsements = requested(ReceiptEndorsements::X509);
      const auto cose_endorsements = requested(ReceiptEndorsements::COSE);

      auto& state_cache = node_context.get_historical_state();
      auto deferred_cache =
        timeout ? node_context.get_subsystem<StateCache>() : nullptr;
      if (timeout && !deferred_cache)
      {
        throw std::logic_error("Historical cache does not support deferral");
      }
      auto network_identity_subsystem =
        node_context.get_subsystem<NetworkIdentitySubsystemInterface>();

      return [f,
              &state_cache,
              timeout,
              deferred_cache,
              network_identity_subsystem,
              available,
              extractor,
              ehandler,
              x509_endorsements,
              cose_endorsements](TEndpointContext& args) {
        // Extract the requested transaction ID
        ccf::TxID target_tx_id;
        {
          const auto tx_id_opt = extractor(args);
          if (tx_id_opt.has_value())
          {
            target_tx_id = tx_id_opt.value();
          }
          else
          {
            ehandler(
              HistoricalQueryErrorCode::TransactionIdMissing,
              "Could not extract Transaction Id",
              args);
            return;
          }
        }

        // Check that the requested transaction ID is available
        {
          auto error_reason = std::format(
            "Transaction {} is not available.", target_tx_id.to_str());
          auto is_available =
            available(target_tx_id.view, target_tx_id.seqno, error_reason);

          switch (is_available)
          {
            case HistoricalTxStatus::Error:
            {
              ehandler(
                HistoricalQueryErrorCode::InternalError,
                std::move(error_reason),
                args);
              return;
            }
            case HistoricalTxStatus::PendingOrUnknown:
            {
              ehandler(
                HistoricalQueryErrorCode::TransactionPending,
                std::move(error_reason),
                args);
              return;
            }
            case HistoricalTxStatus::Invalid:
            {
              ehandler(
                HistoricalQueryErrorCode::TransactionInvalid,
                std::move(error_reason),
                args);
              return;
            }
            case HistoricalTxStatus::Valid:
            {
              break;
            }
          }
        }

        // If recovery in progress, prohibit any historical queries for previous
        // epochs, because the service does not yet have access to the
        // ledger secrets necessary to produce commit evidence.
        auto service = args.tx.template ro<ccf::Service>(Tables::SERVICE);
        auto active_service = service->get();
        if (active_service && active_service->status != ServiceStatus::OPEN)
        {
          if (
            active_service->current_service_create_txid &&
            target_tx_id.view <
              active_service->current_service_create_txid->view)
          {
            auto reason = std::format(
              "Historical transaction {} is not signed by the current service "
              "identity key and cannot be retrieved until recovery is "
              "complete.",
              target_tx_id.to_str());
            ehandler(
              HistoricalQueryErrorCode::TransactionInvalid,
              std::move(reason),
              args);
            return;
          }
        }

        if (timeout)
        {
          auto ctx = std::dynamic_pointer_cast<RpcContextImpl>(args.rpc_ctx);
          if (
            !ctx || !ctx->get_session_context()->interface_id.has_value() ||
            ctx->get_session_context()->is_forwarded)
          {
            ehandler(
              HistoricalQueryErrorCode::InternalError,
              "Deferred historical queries require a local HTTP session.",
              args);
            return;
          }

          auto& query = ctx->deferred_query;
          if (!query)
          {
            query = std::make_shared<DeferredQuery>(
              deferred_cache, target_tx_id, *timeout);
          }
          try
          {
            if (!query->ready())
            {
              ctx->response_is_pending = true;
              return;
            }
          }
          catch (const std::exception& e)
          {
            LOG_FAIL_FMT("Historical query failed: {}", e.what());
            query.reset();
            ehandler(
              HistoricalQueryErrorCode::RetrievalFailed,
              "Could not retrieve historical state.",
              args);
            return;
          }
          if (query->timed_out)
          {
            ehandler(
              HistoricalQueryErrorCode::Timeout,
              "Timed out waiting for historical state and receipt.",
              args);
          }
          else if (
            !query->state || query->state->transaction_id != target_tx_id)
          {
            ehandler(
              HistoricalQueryErrorCode::RetrievalFailed,
              "Could not retrieve the requested historical state and receipt.",
              args);
          }
          else
          {
            f(args, query->state);
          }
          return;
        }

        // We need a handle to determine whether this request is the 'same' as a
        // previous one. For simplicity we use target_tx_id.seqno. This means we
        // keep a lot of state around for old requests! It should be cleaned up
        // manually
        const auto historic_request_handle = target_tx_id.seqno;

        // Get a state at the target version from the cache, if it is present
        auto historical_state =
          state_cache.get_state_at(historic_request_handle, target_tx_id.seqno);
        try
        {
          if (
            historical_state == nullptr ||
            (x509_endorsements &&
             !populate_service_endorsements(
               args.tx,
               historical_state,
               state_cache,
               network_identity_subsystem)) ||
            (cose_endorsements &&
             !populate_cose_service_endorsements(
               args.tx, historical_state, network_identity_subsystem)))
          {
            auto reason = std::format(
              "Historical transaction {} is not currently available.",
              target_tx_id.to_str());
            ehandler(
              HistoricalQueryErrorCode::TransactionPartiallyReady,
              std::move(reason),
              args);
            return;
          }
        }
        catch (const std::exception& e)
        {
          auto reason = std::format(
            "Historical transaction {} failed with error: {}",
            target_tx_id.to_str(),
            e.what());
          ehandler(
            HistoricalQueryErrorCode::InternalError, std::move(reason), args);
          return;
        }

        // Call the provided handler
        f(args, historical_state);
      };
    }
  }

  ccf::endpoints::ReadOnlyEndpointFunction read_only_adapter_v4(
    const HandleReadOnlyHistoricalQuery& f,
    ccf::AbstractNodeContext& node_context,
    const CheckHistoricalTxStatus& available,
    const ReadOnlyTxIDExtractor& extractor,
    const ReadOnlyErrorHandler& ehandler)
  {
    return read_only_adapter_v5(
      f,
      node_context,
      available,
      ReceiptEndorsements::All,
      extractor,
      ehandler);
  }

  ccf::endpoints::EndpointFunction read_write_adapter_v4(
    const HandleReadWriteHistoricalQuery& f,
    ccf::AbstractNodeContext& node_context,
    const CheckHistoricalTxStatus& available,
    const TxIDExtractor& extractor,
    const ErrorHandler& ehandler)
  {
    return read_write_adapter_v5(
      f,
      node_context,
      available,
      ReceiptEndorsements::All,
      extractor,
      ehandler);
  }

  ccf::endpoints::ReadOnlyEndpointFunction read_only_adapter_v5(
    const HandleReadOnlyHistoricalQuery& f,
    ccf::AbstractNodeContext& node_context,
    const CheckHistoricalTxStatus& available,
    ReceiptEndorsements endorsements,
    const ReadOnlyTxIDExtractor& extractor,
    const ReadOnlyErrorHandler& ehandler)
  {
    return _adapter_v5<
      HandleReadOnlyHistoricalQuery,
      ccf::endpoints::ReadOnlyEndpointFunction,
      ccf::endpoints::ReadOnlyEndpointContext>(
      f, node_context, available, extractor, ehandler, endorsements);
  }

  ccf::endpoints::EndpointFunction read_write_adapter_v5(
    const HandleReadWriteHistoricalQuery& f,
    ccf::AbstractNodeContext& node_context,
    const CheckHistoricalTxStatus& available,
    ReceiptEndorsements endorsements,
    const TxIDExtractor& extractor,
    const ErrorHandler& ehandler)
  {
    return _adapter_v5<
      HandleReadWriteHistoricalQuery,
      ccf::endpoints::EndpointFunction,
      ccf::endpoints::EndpointContext>(
      f, node_context, available, extractor, ehandler, endorsements);
  }

  ccf::endpoints::ReadOnlyEndpointFunction deferred_read_only_adapter(
    const HandleReadOnlyHistoricalQuery& f,
    ccf::AbstractNodeContext& node_context,
    const CheckHistoricalTxStatus& available,
    std::chrono::milliseconds timeout,
    const ReadOnlyTxIDExtractor& extractor,
    const ReadOnlyErrorHandler& ehandler)
  {
    if (
      timeout <= std::chrono::milliseconds::zero() ||
      timeout > std::chrono::minutes(1))
    {
      throw std::invalid_argument(
        "Historical query timeout must be in (0, 1min]");
    }
    return _adapter_v5<
      HandleReadOnlyHistoricalQuery,
      ccf::endpoints::ReadOnlyEndpointFunction,
      ccf::endpoints::ReadOnlyEndpointContext>(
      f,
      node_context,
      available,
      extractor,
      ehandler,
      ReceiptEndorsements::None,
      timeout);
  }
}
