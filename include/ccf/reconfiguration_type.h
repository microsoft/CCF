// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/ds/json.h"

#include <cstdint>

namespace ccf
{
  enum class ReconfigurationType : uint8_t
  {
    ONE_TRANSACTION = 0,
    TWO_TRANSACTION = 1
  };
  using enum ReconfigurationType;

  DECLARE_JSON_ENUM(
    ReconfigurationType,
    {{ReconfigurationType::ONE_TRANSACTION, "OneTransaction"},
     {ReconfigurationType::TWO_TRANSACTION, "TwoTransaction"}});
}
