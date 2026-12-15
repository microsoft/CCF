// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

#include "ccf/http_accept.h"

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  std::string input(reinterpret_cast<const char*>(data), size);
  std::vector<ccf::http::AcceptHeaderField> fields;
  try
  {
    fields = ccf::http::parse_accept_header(std::move(input));
  }
  catch (const ccf::RpcException& e)
  {
    if (
      e.error.status != HTTP_STATUS_BAD_REQUEST ||
      e.error.code != ccf::errors::InvalidHeaderValue)
    {
      __builtin_trap();
    }
    return 0;
  }

  const auto descending = [](const auto& a, const auto& b) { return b < a; };
  if (!std::ranges::is_sorted(fields, descending))
  {
    __builtin_trap();
  }

  const auto is_lower_token = [](std::string_view token) {
    return !token.empty() && std::ranges::all_of(token, [](char c) {
      return ccf::http::detail::is_tchar(c) && (c < 'A' || c > 'Z');
    });
  };

  for (const auto& f : fields)
  {
    if (
      std::isnan(f.q_factor) || f.q_factor < 0.0f || f.q_factor > 1.0f ||
      !is_lower_token(f.mime_type) || !is_lower_token(f.mime_subtype) ||
      (f.mime_type == "*" && f.mime_subtype != "*"))
    {
      __builtin_trap();
    }

    // Strict weak ordering: irreflexivity
    if (f < f)
    {
      __builtin_trap();
    }

    std::ignore = f.matches("application/json");
    std::ignore = f.matches("*/*");
    if (f.matches("not_a_mime_type"))
    {
      __builtin_trap();
    }
  }

  // Strict weak ordering: asymmetry on all adjacent pairs
  for (size_t i = 1; i < fields.size(); ++i)
  {
    if ((fields[i - 1] < fields[i]) && (fields[i] < fields[i - 1]))
    {
      __builtin_trap();
    }
  }

  // Strict weak ordering: asymmetry and transitivity on a bounded subset
  // sampled across the full sorted range so wildcards and low-q entries at
  // the tail are checked alongside high-q specific entries at the head.
  constexpr size_t MAX_SWO_SAMPLE = 16;
  std::vector<size_t> sample_indices;
  if (fields.size() <= MAX_SWO_SAMPLE)
  {
    sample_indices.reserve(fields.size());
    for (size_t i = 0; i < fields.size(); ++i)
    {
      sample_indices.push_back(i);
    }
  }
  else
  {
    sample_indices.reserve(MAX_SWO_SAMPLE);
    for (size_t i = 0; i < MAX_SWO_SAMPLE; ++i)
    {
      sample_indices.push_back(
        (i * (fields.size() - 1)) / (MAX_SWO_SAMPLE - 1));
    }
  }

  const auto equiv = [](const auto& a, const auto& b) {
    return !(a < b) && !(b < a);
  };

  for (const size_t i : sample_indices)
  {
    const auto& a = fields[i];
    for (const size_t j : sample_indices)
    {
      const auto& b = fields[j];
      const bool ab = a < b;
      const bool ba = b < a;
      if (ab && ba)
      {
        __builtin_trap();
      }
      if ((a == b) && (ab || ba))
      {
        __builtin_trap();
      }
      for (const size_t k : sample_indices)
      {
        const auto& c = fields[k];
        if (ab && (b < c) && !(a < c))
        {
          __builtin_trap();
        }
        if (equiv(a, b) && equiv(b, c) && !equiv(a, c))
        {
          __builtin_trap();
        }
      }
    }
  }

  return 0;
}
