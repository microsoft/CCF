// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include <cstdint>

enum class CreateNodeStatus : std::uint8_t
{
  /** Call was successful and the node was successfully created */
  OK = 0,

  /** The node could not be created because of an internal error */
  InternalError = 1,

  /** The node has already been created */
  NodeAlreadyCreated = 2,

  /** Enclave initialisation failed */
  EnclaveInitFailed = 6,

  /** The reconfiguration method is not supported */
  ReconfigurationMethodNotSupported = 8,

};
using enum CreateNodeStatus;
