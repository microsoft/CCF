// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C"
{
#endif

  typedef struct CcfHttpParser CcfHttpParser;

  typedef enum CcfHttpParserKind
  {
    CCF_HTTP_PARSER_REQUEST = 1,
    CCF_HTTP_PARSER_RESPONSE = 2,
  } CcfHttpParserKind;

  typedef enum CcfHttpStatus
  {
    CCF_HTTP_OK = 0,
    CCF_HTTP_ERR_PARSE = 1,
    CCF_HTTP_ERR_TARGET_TOO_LONG = 2,
    CCF_HTTP_ERR_HEADER_KEY_TOO_LARGE = 3,
    CCF_HTTP_ERR_HEADER_VALUE_TOO_LARGE = 4,
    CCF_HTTP_ERR_TOO_MANY_HEADERS = 5,
    CCF_HTTP_ERR_BODY_TOO_LARGE = 6,
    CCF_HTTP_ERR_CALLBACK_ABORT = 7,
  } CcfHttpStatus;

  typedef struct CcfHttpParserConfig
  {
    uint64_t max_body_size;
    uint64_t max_header_size;
    uint64_t max_request_target_size;
    uint32_t max_headers_count;
  } CcfHttpParserConfig;

  typedef struct CcfHttpCallbacks
  {
    void* user_data;
    int (*on_message_begin)(void* user_data);
    int (*on_request_head)(
      void* user_data, uint8_t method, const uint8_t* url, size_t url_len);
    int (*on_response_head)(void* user_data, uint16_t status_code);
    int (*on_header)(
      void* user_data,
      const uint8_t* name,
      size_t name_len,
      const uint8_t* value,
      size_t value_len);
    int (*on_headers_complete)(void* user_data);
    int (*on_body)(void* user_data, const uint8_t* data, size_t len);
    int (*on_message_complete)(void* user_data);
  } CcfHttpCallbacks;

  typedef struct CcfHttpExecuteResult
  {
    CcfHttpStatus status;
    // Static NUL-terminated ASCII strings; caller must not free them.
    const char* error_code;
    const char* error_reason;
    size_t error_pos;
    // For CCF_HTTP_ERR_BODY_TOO_LARGE, holds advertised Content-Length if
    // rejected early at headers_complete, or 0 if rejected during body
    // accumulation.
    uint64_t content_length;
  } CcfHttpExecuteResult;

  CcfHttpParser* ccf_rs_http_parser_new(
    CcfHttpParserKind kind, CcfHttpParserConfig config);

  void ccf_rs_http_parser_free(CcfHttpParser* parser);

  void ccf_rs_http_parser_set_lenient_chunked_length(
    CcfHttpParser* parser, bool enabled);

  CcfHttpExecuteResult ccf_rs_http_parser_execute(
    CcfHttpParser* parser,
    const uint8_t* data,
    size_t len,
    const CcfHttpCallbacks* callbacks);

#ifdef __cplusplus
}
#endif
