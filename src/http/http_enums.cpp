// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

#include <cstdlib>
#include <llhttp/llhttp.h>

extern "C"
{
  const char* llhttp_errno_name(llhttp_errno_t err)
  {
#define HTTP_ERRNO_GEN(CODE, NAME, _) \
  case HPE_##NAME: \
  { \
    return "HPE_" #NAME; \
  }
    switch (err)
    {
      HTTP_ERRNO_MAP(HTTP_ERRNO_GEN)
      default:
      {
        std::abort();
      }
    }
#undef HTTP_ERRNO_GEN
  }

  const char* llhttp_method_name(llhttp_method_t method)
  {
#define HTTP_METHOD_GEN(NUM, NAME, STRING) \
  case HTTP_##NAME: \
  { \
    return #STRING; \
  }
    switch (method)
    {
      HTTP_ALL_METHOD_MAP(HTTP_METHOD_GEN)
      default:
      {
        std::abort();
      }
    }
#undef HTTP_METHOD_GEN
  }

  const char* llhttp_status_name(llhttp_status_t status)
  {
#define HTTP_STATUS_GEN(NUM, NAME, STRING) \
  case HTTP_STATUS_##NAME: \
  { \
    return #STRING; \
  }
    switch (status)
    {
      HTTP_STATUS_MAP(HTTP_STATUS_GEN)
      default:
      {
        std::abort();
      }
    }
#undef HTTP_STATUS_GEN
  }
}
