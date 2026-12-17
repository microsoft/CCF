// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/http_status.h"
#include "ccf/node/quote.h"
#include "ccf/odata_error.h"

#include <format>
#include <stdexcept>
#include <utility>

namespace ccf
{
  static ErrorDetails quote_verification_error(QuoteVerificationResult result)
  {
    const auto invalid_quote = [](const char* message) {
      return ErrorDetails{
        HTTP_STATUS_UNAUTHORIZED, errors::InvalidQuote, message};
    };
    switch (result)
    {
      case QuoteVerificationResult::Verified:
      {
        throw std::invalid_argument(
          "quote_verification_error should not be called with Verified result");
      }
      case QuoteVerificationResult::IdentityNotReady:
      {
        return {
          HTTP_STATUS_SERVICE_UNAVAILABLE,
          errors::NodeCannotHandleRequest,
          "Waiting for service identity keys to verify the transparent "
          "statement."};
      }
      case QuoteVerificationResult::Failed:
      {
        return invalid_quote("Quote could not be verified");
      }
      case QuoteVerificationResult::FailedMeasurementNotFound:
      {
        return invalid_quote(
          "Quote does not contain known enclave measurement");
      }
      case QuoteVerificationResult::FailedInvalidQuotedPublicKey:
      {
        return invalid_quote(
          "Quote report data does not match the hash of the public key for "
          "this node");
      }
      case QuoteVerificationResult::FailedHostDataDigestNotFound:
      {
        return invalid_quote("Quote does not contain trusted host data");
      }
      case QuoteVerificationResult::FailedInvalidHostData:
      {
        return invalid_quote("Quote host data is not authorised");
      }
      case QuoteVerificationResult::FailedUVMEndorsementsNotFound:
      {
        return invalid_quote("UVM endorsements are not authorised");
      }
      case QuoteVerificationResult::FailedInvalidCPUID:
      {
        return invalid_quote("Quote CPUID is unknown");
      }
      case QuoteVerificationResult::FailedInvalidTcbVersion:
      {
        return invalid_quote("Quote TCB version is too low");
      }
      default:
      {
        throw std::logic_error(std::format(
          "Unknown QuoteVerificationResult: {}", std::to_underlying(result)));
      }
    }
  }
}