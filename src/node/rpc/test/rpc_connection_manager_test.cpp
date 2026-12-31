// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

#include "node/rpc/rpc_connection_manager.h"

#include <doctest/doctest.h>

TEST_CASE("PQ RPC interfaces require a TLS-capable transport")
{
  ccf::RPCConnectionManager manager(std::make_shared<ccf::RPCMap>());
  ccf::NodeInfoNetwork info;
  auto& interface = info.rpc_interfaces["test"];
  interface.protocol = "tcp";
  SUBCASE("Plaintext")
  {
    interface.endorsement = ccf::Endorsement{ccf::Authority::UNSECURED};
  }
  SUBCASE("UDP")
  {
    interface.protocol = "udp";
  }
  manager.update_listening_interface_options(info);
  interface.tls_mode = ccf::TLSMode::RequirePQ;
  bool rejected = false;
  try
  {
    manager.update_listening_interface_options(info);
  }
  catch (const std::logic_error& e)
  {
    rejected = true;
    CHECK(
      std::string(e.what()) ==
      "RPC interface 'test' requires PQ TLS and cannot use plaintext or UDP");
  }
  CHECK(rejected);
}
