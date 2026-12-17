// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "crypto/openssl/ec_key_pair.h"
#include "node/internal_tables_access.h"

#include <doctest/doctest.h>

namespace ccf::test
{
  struct ServiceKeys
  {
    std::shared_ptr<crypto::ECKeyPair_OpenSSL> key =
      std::make_shared<crypto::ECKeyPair_OpenSSL>(crypto::CurveID::SECP384R1);
    crypto::MLDSAKeyPairPtr pq_key =
      crypto::make_mldsa_key_pair(crypto::MLDSAParameterSet::ML_DSA_65);
  };

  inline crypto::Pem create_and_open_service(
    kv::Store& store,
    const ServiceKeys& keys,
    TxID create_txid,
    bool with_pq,
    std::optional<crypto::Sha256Hash> previous_root = std::nullopt)
  {
    const std::string valid_from = "20240101000000Z";
    const std::string valid_to = "20250101000000Z";
    const auto cert = keys.key->self_sign("CN=test", valid_from, valid_to);
    const auto pq_cert =
      keys.pq_key->self_sign("CN=test", valid_from, valid_to);

    auto create = store.create_tx();
    InternalTablesAccess::create_service(
      create,
      cert,
      pq_cert,
      create_txid,
      nullptr,
      previous_root.has_value(),
      previous_root);
    if (!with_pq)
    {
      // Creation requires both identities. Model a pre-8.x ledger instead.
      auto* service = create.rw<Service>(Tables::SERVICE);
      auto info = service->get().value();
      info.pq_cert.reset();
      service->put(info);
      create.rw<SigningIdentities>(Tables::SIGNING_IDENTITIES)
        ->remove(IdentityType::PQ);
    }
    REQUIRE(create.commit() == kv::CommitResult::SUCCESS);

    auto open = store.create_tx();
    REQUIRE(InternalTablesAccess::endorse_previous_identity(
      open, *keys.key, with_pq ? keys.pq_key : nullptr));
    auto* service = open.rw<Service>(Tables::SERVICE);
    auto info = service->get().value();
    info.status = ServiceStatus::OPEN;
    service->put(info);
    REQUIRE(open.commit() == kv::CommitResult::SUCCESS);
    return cert;
  }
}
