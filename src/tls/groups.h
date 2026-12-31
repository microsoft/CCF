// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

namespace ccf::tls
{
  // OpenSSL group-list syntax, also accepted by libcurl's OpenSSL backend.
  inline constexpr auto HYBRID_GROUPS =
    "SecP384r1MLKEM1024:SecP256r1MLKEM768:X25519MLKEM768";
  inline constexpr auto COMPATIBLE_GROUPS =
    "?SecP384r1MLKEM1024:?SecP256r1MLKEM768:?X25519MLKEM768:"
    "P-521:P-384:P-256";
}
