// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "http_client/curl.h"
#include "tls/groups.h"

namespace ccf::http_client
{
  inline void require_pq_key_exchange(UniqueCURL& curl)
  {
    // Hybrid ML-KEM key exchange requires TLS 1.3 or later.
    curl.set_opt(
      CURLOPT_SSLVERSION, static_cast<long>(CURL_SSLVERSION_TLSv1_3));

    // Restrict curl's TLS backend to the same hybrid groups as native TLS.
    curl.set_opt(CURLOPT_SSL_EC_CURVES, tls::HYBRID_GROUPS);

    // TLS options alone do not prevent requests using plaintext HTTP.
    curl.set_opt(CURLOPT_PROTOCOLS_STR, "https");
  }
}
