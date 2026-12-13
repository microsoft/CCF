// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

use std::ffi::{CStr, c_char, c_int, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;

const STACK_HEADERS_CAP: usize = 64;
const MAX_METHOD_LEN: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CcfHttpParserKind {
    Request = 1,
    Response = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CcfHttpStatus {
    Ok = 0,
    ErrParse = 1,
    ErrTargetTooLong = 2,
    ErrHeaderKeyTooLarge = 3,
    ErrHeaderValueTooLarge = 4,
    ErrTooManyHeaders = 5,
    ErrBodyTooLarge = 6,
    ErrCallbackAbort = 7,
}

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct CcfHttpParserConfig {
    pub max_body_size: u64,
    pub max_header_size: u64,
    pub max_request_target_size: u64,
    pub max_headers_count: u32,
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct CcfHttpCallbacks {
    pub user_data: *mut c_void,
    pub on_message_begin: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    pub on_request_head: Option<unsafe extern "C" fn(*mut c_void, u8, *const u8, usize) -> c_int>,
    pub on_response_head: Option<unsafe extern "C" fn(*mut c_void, u16) -> c_int>,
    pub on_header: Option<
        unsafe extern "C" fn(*mut c_void, *const u8, usize, *const u8, usize) -> c_int,
    >,
    pub on_headers_complete: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    pub on_body: Option<unsafe extern "C" fn(*mut c_void, *const u8, usize) -> c_int>,
    pub on_message_complete: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
}

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct CcfHttpExecuteResult {
    pub status: CcfHttpStatus,
    pub error_code: *const c_char,
    pub error_reason: *const c_char,
    pub error_pos: usize,
    pub content_length: u64,
}

impl CcfHttpExecuteResult {
    const fn ok() -> Self {
        Self {
            status: CcfHttpStatus::Ok,
            error_code: ptr::null(),
            error_reason: ptr::null(),
            error_pos: 0,
            content_length: 0,
        }
    }

    const fn parse_err(code: &'static CStr, reason: &'static CStr, pos: usize) -> Self {
        Self {
            status: CcfHttpStatus::ErrParse,
            error_code: code.as_ptr(),
            error_reason: reason.as_ptr(),
            error_pos: pos,
            content_length: 0,
        }
    }

    const fn limit_err(status: CcfHttpStatus, pos: usize, content_length: u64) -> Self {
        Self {
            status,
            error_code: ptr::null(),
            error_reason: ptr::null(),
            error_pos: pos,
            content_length,
        }
    }

    const fn callback_abort(pos: usize) -> Self {
        Self {
            status: CcfHttpStatus::ErrCallbackAbort,
            error_code: ptr::null(),
            error_reason: ptr::null(),
            error_pos: pos,
            content_length: 0,
        }
    }
}

trait EventSink {
    fn on_message_begin(&mut self) -> bool;
    fn on_request_head(&mut self, method: u8, url: &[u8]) -> bool;
    fn on_response_head(&mut self, status_code: u16) -> bool;
    fn on_header(&mut self, name: &[u8], value: &[u8]) -> bool;
    fn on_headers_complete(&mut self) -> bool;
    fn on_body(&mut self, data: &[u8]) -> bool;
    fn on_message_complete(&mut self) -> bool;
}

struct FfiSink<'a> {
    cb: &'a CcfHttpCallbacks,
}

impl EventSink for FfiSink<'_> {
    fn on_message_begin(&mut self) -> bool {
        match self.cb.on_message_begin {
            Some(f) => unsafe { f(self.cb.user_data) == 0 },
            None => true,
        }
    }

    fn on_request_head(&mut self, method: u8, url: &[u8]) -> bool {
        match self.cb.on_request_head {
            Some(f) => unsafe { f(self.cb.user_data, method, url.as_ptr(), url.len()) == 0 },
            None => true,
        }
    }

    fn on_response_head(&mut self, status_code: u16) -> bool {
        match self.cb.on_response_head {
            Some(f) => unsafe { f(self.cb.user_data, status_code) == 0 },
            None => true,
        }
    }

    fn on_header(&mut self, name: &[u8], value: &[u8]) -> bool {
        match self.cb.on_header {
            Some(f) => unsafe {
                f(
                    self.cb.user_data,
                    name.as_ptr(),
                    name.len(),
                    value.as_ptr(),
                    value.len(),
                ) == 0
            },
            None => true,
        }
    }

    fn on_headers_complete(&mut self) -> bool {
        match self.cb.on_headers_complete {
            Some(f) => unsafe { f(self.cb.user_data) == 0 },
            None => true,
        }
    }

    fn on_body(&mut self, data: &[u8]) -> bool {
        match self.cb.on_body {
            Some(f) => unsafe { f(self.cb.user_data, data.as_ptr(), data.len()) == 0 },
            None => true,
        }
    }

    fn on_message_complete(&mut self) -> bool {
        match self.cb.on_message_complete {
            Some(f) => unsafe { f(self.cb.user_data) == 0 },
            None => true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ParserState {
    StartLineAndHeaders,
    FixedBody { remaining: u64 },
    ChunkSizeLine,
    ChunkData { remaining: u64 },
    ChunkDataCr,
    ChunkDataLf,
    ChunkTrailers,
    BodyUntilEof,
    Closed,
    Failed,
}

#[derive(Clone, Copy, Debug)]
enum BodyFraming {
    None,
    Fixed(u64),
    Chunked,
    UntilEof,
}

pub struct CcfHttpParser {
    kind: CcfHttpParserKind,
    config: CcfHttpParserConfig,
    lenient_chunked_length: bool,
    state: ParserState,
    pending: Vec<u8>,
    body_bytes_received: u64,
    headers_count: u32,
    close_after_message: bool,
}

impl CcfHttpParser {
    fn new(kind: CcfHttpParserKind, config: CcfHttpParserConfig) -> Self {
        Self {
            kind,
            config,
            lenient_chunked_length: false,
            state: ParserState::StartLineAndHeaders,
            pending: Vec::new(),
            body_bytes_received: 0,
            headers_count: 0,
            close_after_message: false,
        }
    }

    fn set_lenient_chunked_length(&mut self, enabled: bool) {
        self.lenient_chunked_length = enabled;
    }

    fn fail(&mut self, err: CcfHttpExecuteResult) -> CcfHttpExecuteResult {
        self.state = ParserState::Failed;
        err
    }

    fn max_head_buffer_budget(&self) -> usize {
        let start_line_budget = match self.kind {
            CcfHttpParserKind::Request => self
                .config
                .max_request_target_size
                .saturating_add(MAX_METHOD_LEN as u64)
                .saturating_add(32),
            CcfHttpParserKind::Response => self.config.max_header_size.max(16 * 1024),
        };
        let per_header_budget = self
            .config
            .max_header_size
            .saturating_mul(2)
            .saturating_add(16);
        let headers_budget = per_header_budget
            .saturating_mul(u64::from(self.config.max_headers_count).saturating_add(1));
        start_line_budget
            .saturating_add(headers_budget)
            .saturating_add(64)
            .min(usize::MAX as u64) as usize
    }

    fn execute(&mut self, input: &[u8], sink: &mut impl EventSink) -> CcfHttpExecuteResult {
        if input.is_empty() {
            return CcfHttpExecuteResult::ok();
        }

        let mut offset: usize = 0;

        while offset < input.len() {
            match self.state {
                ParserState::Failed => {
                    return CcfHttpExecuteResult::parse_err(
                        c"HPE_INTERNAL",
                        c"Parser is in a failed state",
                        offset,
                    );
                }
                ParserState::Closed => {
                    return self.fail(CcfHttpExecuteResult::parse_err(
                        c"HPE_CLOSED_CONNECTION",
                        c"Data received after Connection: close",
                        offset,
                    ));
                }
                ParserState::StartLineAndHeaders => {
                    match self.step_headers(input, &mut offset, sink) {
                        Ok(true) => continue,
                        Ok(false) => break,
                        Err(err) => return self.fail(err),
                    }
                }
                ParserState::FixedBody { remaining } => {
                    let avail = input.len() - offset;
                    let take = remaining.min(avail as u64) as usize;
                    if take > 0 {
                        let new_total = self.body_bytes_received.saturating_add(take as u64);
                        if new_total > self.config.max_body_size {
                            return self.fail(CcfHttpExecuteResult::limit_err(
                                CcfHttpStatus::ErrBodyTooLarge,
                                offset,
                                0,
                            ));
                        }
                        self.body_bytes_received = new_total;
                        if !sink.on_body(&input[offset..offset + take]) {
                            return self.fail(CcfHttpExecuteResult::callback_abort(offset));
                        }
                        offset += take;
                    }
                    let next_remaining = remaining - take as u64;
                    if next_remaining == 0 {
                        if let Err(err) = self.finish_message(offset, sink) {
                            return self.fail(err);
                        }
                    } else {
                        self.state = ParserState::FixedBody {
                            remaining: next_remaining,
                        };
                    }
                }
                ParserState::ChunkSizeLine => {
                    match self.step_chunk_size_line(input, &mut offset) {
                        Ok(true) => continue,
                        Ok(false) => break,
                        Err(err) => return self.fail(err),
                    }
                }
                ParserState::ChunkData { remaining } => {
                    let avail = input.len() - offset;
                    let take = remaining.min(avail as u64) as usize;
                    if take > 0 {
                        let new_total = self.body_bytes_received.saturating_add(take as u64);
                        if new_total > self.config.max_body_size {
                            return self.fail(CcfHttpExecuteResult::limit_err(
                                CcfHttpStatus::ErrBodyTooLarge,
                                offset,
                                0,
                            ));
                        }
                        self.body_bytes_received = new_total;
                        if !sink.on_body(&input[offset..offset + take]) {
                            return self.fail(CcfHttpExecuteResult::callback_abort(offset));
                        }
                        offset += take;
                    }
                    let next_remaining = remaining - take as u64;
                    if next_remaining == 0 {
                        self.state = ParserState::ChunkDataCr;
                    } else {
                        self.state = ParserState::ChunkData {
                            remaining: next_remaining,
                        };
                    }
                }
                ParserState::ChunkDataCr => {
                    if input[offset] != b'\r' {
                        return self.fail(CcfHttpExecuteResult::parse_err(
                            c"HPE_INVALID_CHUNK_SIZE",
                            c"Expected CR after chunk data",
                            offset,
                        ));
                    }
                    offset += 1;
                    self.state = ParserState::ChunkDataLf;
                }
                ParserState::ChunkDataLf => {
                    if input[offset] != b'\n' {
                        return self.fail(CcfHttpExecuteResult::parse_err(
                            c"HPE_STRICT",
                            c"Expected LF after CR following chunk data",
                            offset,
                        ));
                    }
                    offset += 1;
                    self.state = ParserState::ChunkSizeLine;
                }
                ParserState::ChunkTrailers => {
                    match self.step_chunk_trailers(input, &mut offset, sink) {
                        Ok(true) => continue,
                        Ok(false) => break,
                        Err(err) => return self.fail(err),
                    }
                }
                ParserState::BodyUntilEof => {
                    let slice = &input[offset..];
                    let new_total = self.body_bytes_received.saturating_add(slice.len() as u64);
                    if new_total > self.config.max_body_size {
                        return self.fail(CcfHttpExecuteResult::limit_err(
                            CcfHttpStatus::ErrBodyTooLarge,
                            offset,
                            0,
                        ));
                    }
                    self.body_bytes_received = new_total;
                    if !sink.on_body(slice) {
                        return self.fail(CcfHttpExecuteResult::callback_abort(offset));
                    }
                    offset = input.len();
                }
            }
        }

        CcfHttpExecuteResult::ok()
    }

    fn finish_message(
        &mut self,
        offset: usize,
        sink: &mut impl EventSink,
    ) -> Result<(), CcfHttpExecuteResult> {
        if !sink.on_message_complete() {
            return Err(CcfHttpExecuteResult::callback_abort(offset));
        }
        self.body_bytes_received = 0;
        self.headers_count = 0;
        if self.close_after_message {
            self.state = ParserState::Closed;
        } else {
            self.state = ParserState::StartLineAndHeaders;
        }
        self.close_after_message = false;
        Ok(())
    }

    /// Parses the start line and headers.
    /// Returns `Ok(true)` if headers completed and parsing should continue,
    /// `Ok(false)` if more input bytes are needed.
    fn step_headers(
        &mut self,
        input: &[u8],
        offset: &mut usize,
        sink: &mut impl EventSink,
    ) -> Result<bool, CcfHttpExecuteResult> {
        if self.pending.is_empty() {
            // Zero-copy fast path: parse directly from &input[*offset..].
            let slice = &input[*offset..];
            match self.try_parse_head(slice, *offset, sink)? {
                Some(consumed) => {
                    *offset += consumed;
                    return Ok(true);
                }
                None => {
                    // Partial head: validate partial input and enforce early
                    // DoS limits before buffering it in `self.pending`.
                    self.validate_partial_head(slice, *offset)?;
                    self.pending.extend_from_slice(slice);
                    *offset = input.len();
                    return Ok(false);
                }
            }
        }

        // Slow path: `self.pending` already holds partial header bytes from
        // earlier execute() calls.
        let prev_len = self.pending.len();
        let slice = &input[*offset..];

        // Cap the bytes appended into `self.pending` to the configured head
        // budget (+1 byte to trigger limit errors) so an oversized partial
        // packet without `\r\n\r\n` cannot cause unbounded allocation.
        let max_head_budget = self.max_head_buffer_budget();
        let max_append = max_head_budget.saturating_sub(prev_len).saturating_add(1);

        // Find end of headers (\r\n\r\n) or take only enough bytes to avoid
        // copying a large body into `self.pending`.
        let append_len = find_head_end_bound(self.pending.as_slice(), slice).min(max_append);
        self.pending.extend_from_slice(&slice[..append_len]);

        // Move `self.pending` out temporarily so we can borrow it cleanly while
        // mutating `self` inside `try_parse_head`.
        let buf = std::mem::take(&mut self.pending);
        let parse_res = self.try_parse_head(&buf, *offset, sink);
        match parse_res {
            Ok(Some(consumed)) => {
                let consumed_from_input = consumed.saturating_sub(prev_len);
                *offset += consumed_from_input;
                // Keep capacity for reuse across subsequent partial requests.
                let mut reused = buf;
                reused.clear();
                self.pending = reused;
                Ok(true)
            }
            Ok(None) => {
                let validation_res = self.validate_partial_head(&buf, *offset);
                self.pending = buf;
                validation_res?;
                *offset += append_len;
                // If we only appended part of `slice` because we saw a boundary,
                // keep looping; otherwise all of `input` was consumed.
                Ok(*offset < input.len())
            }
            Err(err) => {
                self.pending = buf;
                Err(err)
            }
        }
    }

    fn try_parse_head(
        &mut self,
        buf: &[u8],
        base_offset: usize,
        sink: &mut impl EventSink,
    ) -> Result<Option<usize>, CcfHttpExecuteResult> {
        let max_headers = self.config.max_headers_count as usize;
        let mut stack_headers = [httparse::EMPTY_HEADER; STACK_HEADERS_CAP];

        match self.try_parse_head_with_storage(buf, base_offset, &mut stack_headers, sink) {
            Err(HeadParseFail::NeedMoreHeaderSlots) => {
                if max_headers <= STACK_HEADERS_CAP {
                    return Err(CcfHttpExecuteResult::limit_err(
                        CcfHttpStatus::ErrTooManyHeaders,
                        base_offset,
                        0,
                    ));
                }
                // Allocate max_headers + 1 slots so we can distinguish exact
                // limit from overflow without unbounded allocation.
                let cap = max_headers.saturating_add(1).min(65_536);
                let mut heap_headers = vec![httparse::EMPTY_HEADER; cap];
                match self.try_parse_head_with_storage(buf, base_offset, &mut heap_headers, sink) {
                    Ok(opt) => Ok(opt),
                    Err(HeadParseFail::NeedMoreHeaderSlots) => Err(CcfHttpExecuteResult::limit_err(
                        CcfHttpStatus::ErrTooManyHeaders,
                        base_offset,
                        0,
                    )),
                    Err(HeadParseFail::Fatal(e)) => Err(e),
                }
            }
            Ok(opt) => Ok(opt),
            Err(HeadParseFail::Fatal(e)) => Err(e),
        }
    }

    fn try_parse_head_with_storage<'h, 'b: 'h>(
        &mut self,
        buf: &'b [u8],
        base_offset: usize,
        header_buf: &'h mut [httparse::Header<'b>],
        sink: &mut impl EventSink,
    ) -> Result<Option<usize>, HeadParseFail> {
        let mut parser_cfg = httparse::ParserConfig::default();
        parser_cfg.allow_spaces_after_header_name_in_responses(false);
        parser_cfg.allow_obsolete_multiline_headers_in_responses(false);
        parser_cfg.allow_multiple_spaces_in_request_line_delimiters(false);
        parser_cfg.allow_multiple_spaces_in_response_status_delimiters(false);
        parser_cfg.allow_space_before_first_header_name(false);
        parser_cfg.ignore_invalid_headers_in_responses(false);
        parser_cfg.ignore_invalid_headers_in_requests(false);

        match self.kind {
            CcfHttpParserKind::Request => {
                let mut req = httparse::Request::new(header_buf);
                match parser_cfg.parse_request(&mut req, buf) {
                    Ok(httparse::Status::Partial) => Ok(None),
                    Ok(httparse::Status::Complete(head_len)) => {
                        validate_strict_crlf(&buf[..head_len], false, base_offset)
                            .map_err(HeadParseFail::Fatal)?;

                        let method_str = req.method.ok_or_else(|| {
                            HeadParseFail::Fatal(CcfHttpExecuteResult::parse_err(
                                c"HPE_INVALID_METHOD",
                                c"Missing HTTP method",
                                base_offset,
                            ))
                        })?;
                        let method_id = parse_method(method_str.as_bytes()).ok_or_else(|| {
                            HeadParseFail::Fatal(CcfHttpExecuteResult::parse_err(
                                c"HPE_INVALID_METHOD",
                                c"Invalid HTTP method",
                                base_offset,
                            ))
                        })?;

                        let path = req.path.ok_or_else(|| {
                            HeadParseFail::Fatal(CcfHttpExecuteResult::parse_err(
                                c"HPE_INVALID_URL",
                                c"Missing request target",
                                base_offset,
                            ))
                        })?;
                        let url_bytes = path.as_bytes();
                        if (url_bytes.len() as u64) > self.config.max_request_target_size {
                            return Err(HeadParseFail::Fatal(CcfHttpExecuteResult::limit_err(
                                CcfHttpStatus::ErrTargetTooLong,
                                base_offset,
                                0,
                            )));
                        }

                        let version = req.version.unwrap_or(1);
                        self.process_parsed_headers(
                            Some((method_id, url_bytes)),
                            None,
                            version,
                            req.headers,
                            base_offset,
                            sink,
                        )
                        .map_err(HeadParseFail::Fatal)?;
                        Ok(Some(head_len))
                    }
                    Err(httparse::Error::TooManyHeaders) => {
                        Err(HeadParseFail::NeedMoreHeaderSlots)
                    }
                    Err(e) => Err(HeadParseFail::Fatal(classify_httparse_error(
                        e,
                        buf,
                        base_offset,
                    ))),
                }
            }
            CcfHttpParserKind::Response => {
                let mut res = httparse::Response::new(header_buf);
                match parser_cfg.parse_response(&mut res, buf) {
                    Ok(httparse::Status::Partial) => Ok(None),
                    Ok(httparse::Status::Complete(head_len)) => {
                        validate_strict_crlf(&buf[..head_len], false, base_offset)
                            .map_err(HeadParseFail::Fatal)?;

                        let status_code = res.code.ok_or_else(|| {
                            HeadParseFail::Fatal(CcfHttpExecuteResult::parse_err(
                                c"HPE_INVALID_STATUS",
                                c"Missing HTTP status code",
                                base_offset,
                            ))
                        })?;
                        let version = res.version.unwrap_or(1);
                        self.process_parsed_headers(
                            None,
                            Some(status_code),
                            version,
                            res.headers,
                            base_offset,
                            sink,
                        )
                        .map_err(HeadParseFail::Fatal)?;
                        Ok(Some(head_len))
                    }
                    Err(httparse::Error::TooManyHeaders) => {
                        Err(HeadParseFail::NeedMoreHeaderSlots)
                    }
                    Err(e) => Err(HeadParseFail::Fatal(classify_httparse_error(
                        e,
                        buf,
                        base_offset,
                    ))),
                }
            }
        }
    }

    fn process_parsed_headers(
        &mut self,
        request_head: Option<(u8, &[u8])>,
        response_status: Option<u16>,
        version: u8,
        headers: &[httparse::Header<'_>],
        base_offset: usize,
        sink: &mut impl EventSink,
    ) -> Result<(), CcfHttpExecuteResult> {
        if headers.len() > self.config.max_headers_count as usize {
            return Err(CcfHttpExecuteResult::limit_err(
                CcfHttpStatus::ErrTooManyHeaders,
                base_offset,
                0,
            ));
        }

        // First validate all header sizes and framing semantics before emitting
        // callbacks so malformed or oversized messages never partially fire
        // user-visible state changes.
        let mut content_length: Option<u64> = None;
        let mut has_transfer_encoding = false;
        let mut te_chunked_seen = false;
        let mut te_last_is_chunked = false;
        let mut conn_close = false;
        let mut conn_keep_alive = false;

        for h in headers {
            let name_bytes = h.name.as_bytes();
            let val_bytes = trim_ows(h.value);

            if (name_bytes.len() as u64) > self.config.max_header_size {
                return Err(CcfHttpExecuteResult::limit_err(
                    CcfHttpStatus::ErrHeaderKeyTooLarge,
                    base_offset,
                    0,
                ));
            }
            if (val_bytes.len() as u64) > self.config.max_header_size {
                return Err(CcfHttpExecuteResult::limit_err(
                    CcfHttpStatus::ErrHeaderValueTooLarge,
                    base_offset,
                    0,
                ));
            }

            if name_bytes.eq_ignore_ascii_case(b"content-length") {
                if content_length.is_some() {
                    return Err(CcfHttpExecuteResult::parse_err(
                        c"HPE_UNEXPECTED_CONTENT_LENGTH",
                        c"Duplicate Content-Length header",
                        base_offset,
                    ));
                }
                let parsed_len = parse_content_length(val_bytes).ok_or_else(|| {
                    CcfHttpExecuteResult::parse_err(
                        c"HPE_INVALID_CONTENT_LENGTH",
                        c"Invalid Content-Length header value",
                        base_offset,
                    )
                })?;
                content_length = Some(parsed_len);
            } else if name_bytes.eq_ignore_ascii_case(b"transfer-encoding") {
                has_transfer_encoding = true;
                parse_transfer_encoding(
                    val_bytes,
                    &mut te_chunked_seen,
                    &mut te_last_is_chunked,
                    base_offset,
                )?;
            } else if name_bytes.eq_ignore_ascii_case(b"connection") {
                for raw_tok in val_bytes.split(|&b| b == b',') {
                    let tok = trim_ows(raw_tok);
                    if tok.eq_ignore_ascii_case(b"close") {
                        conn_close = true;
                    } else if tok.eq_ignore_ascii_case(b"keep-alive") {
                        conn_keep_alive = true;
                    }
                }
            }
        }

        // RFC 9112 section 6.1 & 6.3 smuggling rules:
        if has_transfer_encoding {
            if !te_last_is_chunked {
                return Err(CcfHttpExecuteResult::parse_err(
                    c"HPE_INVALID_TRANSFER_ENCODING",
                    c"Transfer-Encoding must end with chunked",
                    base_offset,
                ));
            }
            if content_length.is_some() && !self.lenient_chunked_length {
                return Err(CcfHttpExecuteResult::parse_err(
                    c"HPE_UNEXPECTED_CONTENT_LENGTH",
                    c"Content-Length cannot be present with Transfer-Encoding",
                    base_offset,
                ));
            }
        }

        let framing = if has_transfer_encoding {
            BodyFraming::Chunked
        } else if let Some(status) = response_status {
            if (100..200).contains(&status) || status == 204 || status == 304 {
                BodyFraming::None
            } else if let Some(cl) = content_length {
                if cl == 0 {
                    BodyFraming::None
                } else {
                    BodyFraming::Fixed(cl)
                }
            } else {
                BodyFraming::UntilEof
            }
        } else if let Some(cl) = content_length {
            if cl == 0 {
                BodyFraming::None
            } else {
                BodyFraming::Fixed(cl)
            }
        } else {
            BodyFraming::None
        };

        // Early Content-Length size limit check before any body bytes arrive.
        // For chunked bodies, Content-Length is ignored (if lenient) and the
        // accumulation check in body processing enforces max_body_size.
        if let BodyFraming::Fixed(cl) = framing
            && cl > self.config.max_body_size
        {
            return Err(CcfHttpExecuteResult::limit_err(
                CcfHttpStatus::ErrBodyTooLarge,
                base_offset,
                cl,
            ));
        }

        self.close_after_message = conn_close || (version == 0 && !conn_keep_alive);
        self.body_bytes_received = 0;
        self.headers_count = headers.len() as u32;

        if !sink.on_message_begin() {
            return Err(CcfHttpExecuteResult::callback_abort(base_offset));
        }
        if let Some((method, url)) = request_head
            && !sink.on_request_head(method, url)
        {
            return Err(CcfHttpExecuteResult::callback_abort(base_offset));
        }
        if let Some(status) = response_status
            && !sink.on_response_head(status)
        {
            return Err(CcfHttpExecuteResult::callback_abort(base_offset));
        }

        for h in headers {
            let val = trim_ows(h.value);
            if !sink.on_header(h.name.as_bytes(), val) {
                return Err(CcfHttpExecuteResult::callback_abort(base_offset));
            }
        }

        if !sink.on_headers_complete() {
            return Err(CcfHttpExecuteResult::callback_abort(base_offset));
        }

        match framing {
            BodyFraming::None => {
                self.finish_message(base_offset, sink)?;
            }
            BodyFraming::Fixed(cl) => {
                self.state = ParserState::FixedBody { remaining: cl };
            }
            BodyFraming::Chunked => {
                self.state = ParserState::ChunkSizeLine;
            }
            BodyFraming::UntilEof => {
                self.state = ParserState::BodyUntilEof;
            }
        }

        Ok(())
    }

    /// Validates an incomplete start-line/header buffer so DoS limits and
    /// strict line endings fail immediately on streaming/partial input rather
    /// than buffering unbounded data until `\r\n\r\n`.
    fn validate_partial_head(
        &self,
        buf: &[u8],
        base_offset: usize,
    ) -> Result<(), CcfHttpExecuteResult> {
        validate_strict_crlf(buf, true, base_offset)?;

        let first_crlf = find_crlf(buf);
        let start_line = match first_crlf {
            Some(pos) => &buf[..pos],
            None => buf,
        };

        match self.kind {
            CcfHttpParserKind::Request => {
                if let Some(first_sp) = start_line.iter().position(|&b| b == b' ') {
                    let method_bytes = &start_line[..first_sp];
                    if parse_method(method_bytes).is_none() {
                        return Err(CcfHttpExecuteResult::parse_err(
                            c"HPE_INVALID_METHOD",
                            c"Invalid HTTP method",
                            base_offset,
                        ));
                    }
                    let after_method = &start_line[first_sp + 1..];
                    let target_len = match after_method.iter().position(|&b| b == b' ') {
                        Some(second_sp) => {
                            let ver_raw = &after_method[second_sp + 1..];
                            let ver = if first_crlf.is_none() && ver_raw.last() == Some(&b'\r') {
                                &ver_raw[..ver_raw.len() - 1]
                            } else {
                                ver_raw
                            };
                            if !b"HTTP/1.0".starts_with(ver) && !b"HTTP/1.1".starts_with(ver) {
                                return Err(CcfHttpExecuteResult::parse_err(
                                    c"HPE_INVALID_VERSION",
                                    c"Invalid HTTP version",
                                    base_offset + first_sp + 1 + second_sp + 1,
                                ));
                            }
                            second_sp
                        }
                        None => {
                            // Exclude a trailing '\r' that may be the start of "\r\n".
                            if first_crlf.is_none() && after_method.last() == Some(&b'\r') {
                                after_method.len() - 1
                            } else {
                                after_method.len()
                            }
                        }
                    };
                    if (target_len as u64) > self.config.max_request_target_size {
                        return Err(CcfHttpExecuteResult::limit_err(
                            CcfHttpStatus::ErrTargetTooLong,
                            base_offset,
                            0,
                        ));
                    }
                } else if first_crlf.is_some() || !is_known_method_prefix(start_line) {
                    return Err(CcfHttpExecuteResult::parse_err(
                        c"HPE_INVALID_METHOD",
                        c"Invalid HTTP method",
                        base_offset,
                    ));
                }
            }
            CcfHttpParserKind::Response => {
                // Reject non-HTTP/1.x prefixes on partial status lines immediately.
                let prefix_len = start_line.len().min(9);
                let prefix = &start_line[..prefix_len];
                if !b"HTTP/1.0 ".starts_with(prefix) && !b"HTTP/1.1 ".starts_with(prefix) {
                    return Err(CcfHttpExecuteResult::parse_err(
                        c"HPE_INVALID_CONSTANT",
                        c"Invalid HTTP response status line",
                        base_offset,
                    ));
                }
                // Bound partial status line length against slowloris DoS.
                let max_status_line = self.config.max_header_size.max(16 * 1024);
                if (start_line.len() as u64) > max_status_line {
                    return Err(CcfHttpExecuteResult::limit_err(
                        CcfHttpStatus::ErrHeaderValueTooLarge,
                        base_offset,
                        0,
                    ));
                }
            }
        }

        // Validate partial and complete header lines after the start line.
        if let Some(pos) = first_crlf {
            let mut rest = &buf[pos + 2..];
            let mut count: u32 = 0;
            while !rest.is_empty() {
                let (line, next) = match find_crlf(rest) {
                    Some(end) => (&rest[..end], &rest[end + 2..]),
                    None => (rest, &[][..]),
                };
                if line.is_empty() {
                    break;
                }
                count = count.saturating_add(1);
                if count > self.config.max_headers_count {
                    return Err(CcfHttpExecuteResult::limit_err(
                        CcfHttpStatus::ErrTooManyHeaders,
                        base_offset,
                        0,
                    ));
                }
                if let Some(colon) = line.iter().position(|&b| b == b':') {
                    if (colon as u64) > self.config.max_header_size {
                        return Err(CcfHttpExecuteResult::limit_err(
                            CcfHttpStatus::ErrHeaderKeyTooLarge,
                            base_offset,
                            0,
                        ));
                    }
                    let val = trim_ows_start(&line[colon + 1..]);
                    let val_len = if next.is_empty() && val.last() == Some(&b'\r') {
                        val.len() - 1
                    } else {
                        trim_ows_end(val).len()
                    };
                    if (val_len as u64) > self.config.max_header_size {
                        return Err(CcfHttpExecuteResult::limit_err(
                            CcfHttpStatus::ErrHeaderValueTooLarge,
                            base_offset,
                            0,
                        ));
                    }
                } else {
                    let key_len = if next.is_empty() && line.last() == Some(&b'\r') {
                        line.len() - 1
                    } else {
                        line.len()
                    };
                    if (key_len as u64) > self.config.max_header_size {
                        return Err(CcfHttpExecuteResult::limit_err(
                            CcfHttpStatus::ErrHeaderKeyTooLarge,
                            base_offset,
                            0,
                        ));
                    }
                }
                rest = next;
            }
        }

        Ok(())
    }

    fn step_chunk_size_line(
        &mut self,
        input: &[u8],
        offset: &mut usize,
    ) -> Result<bool, CcfHttpExecuteResult> {
        let max_line_len = self.config.max_header_size.max(1024) as usize;
        if self.pending.is_empty() {
            let slice = &input[*offset..];
            if let Some(lf_pos) = slice.iter().position(|&b| b == b'\n') {
                if lf_pos == 0 || slice[lf_pos - 1] != b'\r' {
                    return Err(CcfHttpExecuteResult::parse_err(
                        c"HPE_STRICT",
                        c"Expected CRLF at end of chunk size line",
                        *offset + lf_pos,
                    ));
                }
                let line = &slice[..lf_pos - 1];
                if line.len() > max_line_len {
                    return Err(CcfHttpExecuteResult::parse_err(
                        c"HPE_INVALID_CHUNK_SIZE",
                        c"Chunk size line too long",
                        *offset,
                    ));
                }
                let chunk_size = parse_chunk_size_line(line, *offset)?;
                *offset += lf_pos + 1;
                self.state = if chunk_size == 0 {
                    ParserState::ChunkTrailers
                } else {
                    ParserState::ChunkData {
                        remaining: chunk_size,
                    }
                };
                return Ok(true);
            }
            // No '\n' yet; validate partial line for bare '\r' and length limit.
            validate_strict_crlf(slice, true, *offset)?;
            if slice.len() > max_line_len {
                return Err(CcfHttpExecuteResult::parse_err(
                    c"HPE_INVALID_CHUNK_SIZE",
                    c"Chunk size line too long",
                    *offset,
                ));
            }
            self.pending.extend_from_slice(slice);
            *offset = input.len();
            return Ok(false);
        }

        let slice = &input[*offset..];
        if let Some(lf_pos) = slice.iter().position(|&b| b == b'\n') {
            if self.pending.len().saturating_add(lf_pos) > max_line_len.saturating_add(1) {
                return Err(CcfHttpExecuteResult::parse_err(
                    c"HPE_INVALID_CHUNK_SIZE",
                    c"Chunk size line too long",
                    *offset,
                ));
            }
            self.pending.extend_from_slice(&slice[..=lf_pos]);
            let end = self.pending.len() - 1;
            if end == 0 || self.pending[end - 1] != b'\r' {
                return Err(CcfHttpExecuteResult::parse_err(
                    c"HPE_STRICT",
                    c"Expected CRLF at end of chunk size line",
                    *offset + lf_pos,
                ));
            }
            if end - 1 > max_line_len {
                return Err(CcfHttpExecuteResult::parse_err(
                    c"HPE_INVALID_CHUNK_SIZE",
                    c"Chunk size line too long",
                    *offset,
                ));
            }
            let chunk_size = parse_chunk_size_line(&self.pending[..end - 1], *offset)?;
            self.pending.clear();
            *offset += lf_pos + 1;
            self.state = if chunk_size == 0 {
                ParserState::ChunkTrailers
            } else {
                ParserState::ChunkData {
                    remaining: chunk_size,
                }
            };
            return Ok(true);
        }

        if self.pending.len().saturating_add(slice.len()) > max_line_len.saturating_add(1) {
            return Err(CcfHttpExecuteResult::parse_err(
                c"HPE_INVALID_CHUNK_SIZE",
                c"Chunk size line too long",
                *offset,
            ));
        }
        self.pending.extend_from_slice(slice);
        validate_strict_crlf(&self.pending, true, *offset)?;
        if self.pending.len() > max_line_len {
            return Err(CcfHttpExecuteResult::parse_err(
                c"HPE_INVALID_CHUNK_SIZE",
                c"Chunk size line too long",
                *offset,
            ));
        }
        *offset = input.len();
        Ok(false)
    }

    fn step_chunk_trailers(
        &mut self,
        input: &[u8],
        offset: &mut usize,
        sink: &mut impl EventSink,
    ) -> Result<bool, CcfHttpExecuteResult> {
        let max_line_len = self
            .config
            .max_header_size
            .saturating_mul(2)
            .saturating_add(16);

        let line_owned: Option<Vec<u8>>;
        let line: &[u8];

        if self.pending.is_empty() {
            let slice = &input[*offset..];
            if let Some(lf_pos) = slice.iter().position(|&b| b == b'\n') {
                if lf_pos == 0 || slice[lf_pos - 1] != b'\r' {
                    return Err(CcfHttpExecuteResult::parse_err(
                        c"HPE_STRICT",
                        c"Expected CRLF in chunk trailers",
                        *offset + lf_pos,
                    ));
                }
                line_owned = None;
                line = &slice[..lf_pos - 1];
                *offset += lf_pos + 1;
            } else {
                validate_strict_crlf(slice, true, *offset)?;
                if (slice.len() as u64) > max_line_len {
                    return Err(CcfHttpExecuteResult::limit_err(
                        CcfHttpStatus::ErrHeaderValueTooLarge,
                        *offset,
                        0,
                    ));
                }
                self.pending.extend_from_slice(slice);
                *offset = input.len();
                return Ok(false);
            }
        } else {
            let slice = &input[*offset..];
            if let Some(lf_pos) = slice.iter().position(|&b| b == b'\n') {
                if (self.pending.len().saturating_add(lf_pos) as u64)
                    > max_line_len.saturating_add(1)
                {
                    return Err(CcfHttpExecuteResult::limit_err(
                        CcfHttpStatus::ErrHeaderValueTooLarge,
                        *offset,
                        0,
                    ));
                }
                self.pending.extend_from_slice(&slice[..=lf_pos]);
                let end = self.pending.len() - 1;
                if end == 0 || self.pending[end - 1] != b'\r' {
                    return Err(CcfHttpExecuteResult::parse_err(
                        c"HPE_STRICT",
                        c"Expected CRLF in chunk trailers",
                        *offset + lf_pos,
                    ));
                }
                let mut buf = std::mem::take(&mut self.pending);
                buf.truncate(end - 1);
                line_owned = Some(buf);
                line = line_owned.as_deref().unwrap_or(&[]);
                *offset += lf_pos + 1;
            } else {
                if (self.pending.len().saturating_add(slice.len()) as u64)
                    > max_line_len.saturating_add(1)
                {
                    return Err(CcfHttpExecuteResult::limit_err(
                        CcfHttpStatus::ErrHeaderValueTooLarge,
                        *offset,
                        0,
                    ));
                }
                self.pending.extend_from_slice(slice);
                validate_strict_crlf(&self.pending, true, *offset)?;
                if (self.pending.len() as u64) > max_line_len {
                    return Err(CcfHttpExecuteResult::limit_err(
                        CcfHttpStatus::ErrHeaderValueTooLarge,
                        *offset,
                        0,
                    ));
                }
                *offset = input.len();
                return Ok(false);
            }
        }

        if line.is_empty() {
            if let Some(mut buf) = line_owned {
                buf.clear();
                self.pending = buf;
            }
            self.finish_message(*offset, sink)?;
            return Ok(true);
        }

        // Parse a trailer header line: name ":" OWS value OWS
        let res = (|| -> Result<(), CcfHttpExecuteResult> {
            self.headers_count = self.headers_count.saturating_add(1);
            if self.headers_count > self.config.max_headers_count {
                return Err(CcfHttpExecuteResult::limit_err(
                    CcfHttpStatus::ErrTooManyHeaders,
                    *offset,
                    0,
                ));
            }
            let colon = line.iter().position(|&b| b == b':').ok_or_else(|| {
                CcfHttpExecuteResult::parse_err(
                    c"HPE_INVALID_HEADER_TOKEN",
                    c"Invalid trailer header",
                    *offset,
                )
            })?;
            let name = &line[..colon];
            if name.is_empty() || name.iter().any(|&b| !is_tchar(b)) {
                return Err(CcfHttpExecuteResult::parse_err(
                    c"HPE_INVALID_HEADER_TOKEN",
                    c"Invalid trailer header name",
                    *offset,
                ));
            }
            if (name.len() as u64) > self.config.max_header_size {
                return Err(CcfHttpExecuteResult::limit_err(
                    CcfHttpStatus::ErrHeaderKeyTooLarge,
                    *offset,
                    0,
                ));
            }
            let value = trim_ows(&line[colon + 1..]);
            if value.iter().any(|&b| !is_field_vchar_or_ows(b)) {
                return Err(CcfHttpExecuteResult::parse_err(
                    c"HPE_INVALID_HEADER_TOKEN",
                    c"Invalid trailer header value",
                    *offset,
                ));
            }
            if (value.len() as u64) > self.config.max_header_size {
                return Err(CcfHttpExecuteResult::limit_err(
                    CcfHttpStatus::ErrHeaderValueTooLarge,
                    *offset,
                    0,
                ));
            }
            if !sink.on_header(name, value) {
                return Err(CcfHttpExecuteResult::callback_abort(*offset));
            }
            Ok(())
        })();

        if let Some(mut buf) = line_owned {
            buf.clear();
            self.pending = buf;
        }
        res?;
        Ok(true)
    }
}

enum HeadParseFail {
    NeedMoreHeaderSlots,
    Fatal(CcfHttpExecuteResult),
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

/// Returns how many bytes of `slice` should be appended to `pending` so that
/// we include the `\r\n\r\n` header terminator if present without needlessly
/// copying a large HTTP body into `pending`.
fn find_head_end_bound(pending: &[u8], slice: &[u8]) -> usize {
    // Check if the 4-byte boundary "\r\n\r\n" straddles the end of `pending`
    // and the beginning of `slice`.
    let tail_len = pending.len().min(3);
    if tail_len > 0 {
        let mut combined = [0u8; 6];
        let head_take = slice.len().min(3);
        combined[..tail_len].copy_from_slice(&pending[pending.len() - tail_len..]);
        combined[tail_len..tail_len + head_take].copy_from_slice(&slice[..head_take]);
        let total = tail_len + head_take;
        if let Some(pos) = combined[..total].windows(4).position(|w| w == b"\r\n\r\n") {
            let end_in_combined = pos + 4;
            if end_in_combined > tail_len {
                return end_in_combined - tail_len;
            }
        }
    }

    if let Some(pos) = slice.windows(4).position(|w| w == b"\r\n\r\n") {
        return pos + 4;
    }

    slice.len()
}

fn validate_strict_crlf(
    buf: &[u8],
    allow_trailing_cr: bool,
    base_offset: usize,
) -> Result<(), CcfHttpExecuteResult> {
    let len = buf.len();
    let mut i = 0;
    while i < len {
        match buf[i] {
            b'\r' => {
                if i + 1 < len {
                    if buf[i + 1] != b'\n' {
                        return Err(CcfHttpExecuteResult::parse_err(
                            c"HPE_STRICT",
                            c"Expected LF after CR",
                            base_offset + i + 1,
                        ));
                    }
                    i += 2;
                    continue;
                } else if !allow_trailing_cr {
                    return Err(CcfHttpExecuteResult::parse_err(
                        c"HPE_STRICT",
                        c"Expected LF after CR",
                        base_offset + i,
                    ));
                }
            }
            b'\n' => {
                return Err(CcfHttpExecuteResult::parse_err(
                    c"HPE_INVALID_HEADER_TOKEN",
                    c"Unexpected LF without preceding CR",
                    base_offset + i,
                ));
            }
            _ => {}
        }
        i += 1;
    }
    Ok(())
}

fn classify_httparse_error(
    err: httparse::Error,
    buf: &[u8],
    base_offset: usize,
) -> CcfHttpExecuteResult {
    // Check up to the first "\r\n\r\n" (so body bytes are not scanned) for
    // strict CRLF violations first, matching llhttp error codes.
    let inspect_end = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .unwrap_or(buf.len());
    if let Err(crlf_err) = validate_strict_crlf(&buf[..inspect_end], true, base_offset) {
        return crlf_err;
    }

    match err {
        httparse::Error::HeaderName => CcfHttpExecuteResult::parse_err(
            c"HPE_INVALID_HEADER_TOKEN",
            c"Invalid header name",
            base_offset,
        ),
        httparse::Error::HeaderValue => CcfHttpExecuteResult::parse_err(
            c"HPE_INVALID_HEADER_TOKEN",
            c"Invalid header value",
            base_offset,
        ),
        httparse::Error::NewLine => CcfHttpExecuteResult::parse_err(
            c"HPE_STRICT",
            c"Invalid line terminator",
            base_offset,
        ),
        httparse::Error::Status => CcfHttpExecuteResult::parse_err(
            c"HPE_INVALID_STATUS",
            c"Invalid response status",
            base_offset,
        ),
        httparse::Error::Token => CcfHttpExecuteResult::parse_err(
            c"HPE_INVALID_METHOD",
            c"Invalid HTTP token",
            base_offset,
        ),
        httparse::Error::TooManyHeaders => {
            CcfHttpExecuteResult::limit_err(CcfHttpStatus::ErrTooManyHeaders, base_offset, 0)
        }
        httparse::Error::Version => CcfHttpExecuteResult::parse_err(
            c"HPE_INVALID_VERSION",
            c"Invalid HTTP version",
            base_offset,
        ),
    }
}

fn trim_ows_start(mut b: &[u8]) -> &[u8] {
    while let Some(&first) = b.first() {
        if first == b' ' || first == b'\t' {
            b = &b[1..];
        } else {
            break;
        }
    }
    b
}

fn trim_ows_end(mut b: &[u8]) -> &[u8] {
    while let Some(&last) = b.last() {
        if last == b' ' || last == b'\t' {
            b = &b[..b.len() - 1];
        } else {
            break;
        }
    }
    b
}

fn trim_ows(b: &[u8]) -> &[u8] {
    trim_ows_end(trim_ows_start(b))
}

fn parse_content_length(b: &[u8]) -> Option<u64> {
    if b.is_empty() {
        return None;
    }
    let mut val: u64 = 0;
    for &c in b {
        if !c.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(u64::from(c - b'0'))?;
    }
    Some(val)
}

fn parse_transfer_encoding(
    value: &[u8],
    chunked_seen: &mut bool,
    last_is_chunked: &mut bool,
    base_offset: usize,
) -> Result<(), CcfHttpExecuteResult> {
    if value.is_empty() {
        return Err(CcfHttpExecuteResult::parse_err(
            c"HPE_INVALID_TRANSFER_ENCODING",
            c"Empty Transfer-Encoding header",
            base_offset,
        ));
    }

    let mut saw_coding = false;
    for raw_item in value.split(|&b| b == b',') {
        let item = trim_ows(raw_item);
        if item.is_empty() || item.iter().any(|&b| !is_tchar(b)) {
            return Err(CcfHttpExecuteResult::parse_err(
                c"HPE_INVALID_TRANSFER_ENCODING",
                c"Invalid Transfer-Encoding value",
                base_offset,
            ));
        }
        saw_coding = true;
        if *chunked_seen {
            // RFC 9112 section 6.3: chunked must be the final coding and must
            // not appear more than once.
            return Err(CcfHttpExecuteResult::parse_err(
                c"HPE_INVALID_TRANSFER_ENCODING",
                c"Transfer-Encoding coding after chunked",
                base_offset,
            ));
        }
        if item.eq_ignore_ascii_case(b"chunked") {
            *chunked_seen = true;
            *last_is_chunked = true;
        } else {
            *last_is_chunked = false;
        }
    }

    if !saw_coding {
        return Err(CcfHttpExecuteResult::parse_err(
            c"HPE_INVALID_TRANSFER_ENCODING",
            c"Empty Transfer-Encoding header",
            base_offset,
        ));
    }

    Ok(())
}

/// Parses RFC 9112 section 7.1 chunk-size [ chunk-ext ] (without trailing CRLF).
fn parse_chunk_size_line(line: &[u8], base_offset: usize) -> Result<u64, CcfHttpExecuteResult> {
    if line.is_empty() {
        return Err(CcfHttpExecuteResult::parse_err(
            c"HPE_INVALID_CHUNK_SIZE",
            c"Empty chunk size",
            base_offset,
        ));
    }

    let mut idx = 0;
    let mut size: u64 = 0;
    while idx < line.len() {
        let b = line[idx];
        let digit = match b {
            b'0'..=b'9' => u64::from(b - b'0'),
            b'a'..=b'f' => u64::from(b - b'a' + 10),
            b'A'..=b'F' => u64::from(b - b'A' + 10),
            _ => break,
        };
        size = size
            .checked_mul(16)
            .and_then(|v| v.checked_add(digit))
            .ok_or_else(|| {
                CcfHttpExecuteResult::parse_err(
                    c"HPE_INVALID_CHUNK_SIZE",
                    c"Chunk size overflow",
                    base_offset + idx,
                )
            })?;
        idx += 1;
    }

    if idx == 0 {
        return Err(CcfHttpExecuteResult::parse_err(
            c"HPE_INVALID_CHUNK_SIZE",
            c"Invalid character in chunk size",
            base_offset,
        ));
    }

    if idx < line.len() {
        validate_chunk_extensions(&line[idx..], base_offset + idx)?;
    }

    Ok(size)
}

/// Validates RFC 9112 section 7.1.1 chunk-ext grammar:
///   chunk-ext      = *( BWS ";" BWS chunk-ext-name [ BWS "=" BWS chunk-ext-val ] )
///   chunk-ext-name = token
///   chunk-ext-val  = token / quoted-string
///   quoted-string  = DQUOTE *( qdtext / quoted-pair ) DQUOTE
fn validate_chunk_extensions(ext: &[u8], base_offset: usize) -> Result<(), CcfHttpExecuteResult> {
    let mut i = 0;
    let len = ext.len();

    while i < len {
        // BWS before ';'
        while i < len && (ext[i] == b' ' || ext[i] == b'\t') {
            i += 1;
        }
        if i == len || ext[i] != b';' {
            return Err(CcfHttpExecuteResult::parse_err(
                c"HPE_INVALID_CHUNK_SIZE",
                c"Invalid character after chunk size",
                base_offset + i,
            ));
        }
        i += 1;

        // BWS after ';'
        while i < len && (ext[i] == b' ' || ext[i] == b'\t') {
            i += 1;
        }

        // chunk-ext-name = 1*tchar
        let name_start = i;
        while i < len && is_tchar(ext[i]) {
            i += 1;
        }
        if i == name_start {
            return Err(CcfHttpExecuteResult::parse_err(
                c"HPE_STRICT",
                c"Invalid chunk extension name",
                base_offset + i,
            ));
        }

        // Optional BWS "=" BWS chunk-ext-val
        let after_name = i;
        while i < len && (ext[i] == b' ' || ext[i] == b'\t') {
            i += 1;
        }
        if i < len && ext[i] == b'=' {
            i += 1;
            while i < len && (ext[i] == b' ' || ext[i] == b'\t') {
                i += 1;
            }
            if i == len {
                return Err(CcfHttpExecuteResult::parse_err(
                    c"HPE_STRICT",
                    c"Missing chunk extension value",
                    base_offset + i,
                ));
            }
            if ext[i] == b'"' {
                i += 1;
                let mut closed = false;
                while i < len {
                    let b = ext[i];
                    if b == b'"' {
                        i += 1;
                        closed = true;
                        break;
                    } else if b == b'\\' {
                        i += 1;
                        if i == len || !is_quoted_pair_char(ext[i]) {
                            return Err(CcfHttpExecuteResult::parse_err(
                                c"HPE_STRICT",
                                c"Invalid escape in quoted chunk extension",
                                base_offset + i,
                            ));
                        }
                        i += 1;
                    } else if is_qdtext(b) {
                        i += 1;
                    } else {
                        return Err(CcfHttpExecuteResult::parse_err(
                            c"HPE_STRICT",
                            c"Invalid character in quoted chunk extension",
                            base_offset + i,
                        ));
                    }
                }
                if !closed {
                    return Err(CcfHttpExecuteResult::parse_err(
                        c"HPE_STRICT",
                        c"Unterminated quoted chunk extension",
                        base_offset + i,
                    ));
                }
            } else {
                let val_start = i;
                while i < len && is_tchar(ext[i]) {
                    i += 1;
                }
                if i == val_start {
                    return Err(CcfHttpExecuteResult::parse_err(
                        c"HPE_STRICT",
                        c"Invalid chunk extension value",
                        base_offset + i,
                    ));
                }
            }
        } else {
            // Rewind only if trailing BWS is not followed by another ';'.
            if i == len && after_name < len {
                return Err(CcfHttpExecuteResult::parse_err(
                    c"HPE_STRICT",
                    c"Trailing whitespace after chunk extension",
                    base_offset + after_name,
                ));
            }
        }
    }

    Ok(())
}

/// RFC 9110 section 5.6.2 `tchar`.
const fn is_tchar(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.'
            | b'^' | b'_' | b'`' | b'|' | b'~'
            | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'
    )
}

/// RFC 9110 section 5.6.4 `qdtext`: HTAB / SP / %x21 / %x23-5B / %x5D-7E / obs-text
const fn is_qdtext(b: u8) -> bool {
    matches!(b, b'\t' | b' ' | 0x21 | 0x23..=0x5B | 0x5D..=0x7E | 0x80..=0xFF)
}

/// RFC 9110 section 5.6.4 `quoted-pair` payload: HTAB / SP / VCHAR / obs-text
const fn is_quoted_pair_char(b: u8) -> bool {
    matches!(b, b'\t' | b' ' | 0x21..=0x7E | 0x80..=0xFF)
}

/// RFC 9110 section 5.5 field-vchar / OWS
const fn is_field_vchar_or_ows(b: u8) -> bool {
    matches!(b, b'\t' | b' ' | 0x21..=0x7E | 0x80..=0xFF)
}

const KNOWN_METHOD_NAMES: &[&[u8]] = &[
    b"DELETE",
    b"GET",
    b"HEAD",
    b"POST",
    b"PUT",
    b"CONNECT",
    b"OPTIONS",
    b"TRACE",
    b"COPY",
    b"LOCK",
    b"MKCOL",
    b"MOVE",
    b"PROPFIND",
    b"PROPPATCH",
    b"SEARCH",
    b"UNLOCK",
    b"BIND",
    b"REBIND",
    b"UNBIND",
    b"ACL",
    b"REPORT",
    b"MKACTIVITY",
    b"CHECKOUT",
    b"MERGE",
    b"M-SEARCH",
    b"NOTIFY",
    b"SUBSCRIBE",
    b"UNSUBSCRIBE",
    b"PATCH",
    b"PURGE",
    b"MKCALENDAR",
    b"LINK",
    b"UNLINK",
    b"SOURCE",
    b"PRI",
    b"DESCRIBE",
    b"ANNOUNCE",
    b"SETUP",
    b"PLAY",
    b"PAUSE",
    b"TEARDOWN",
    b"GET_PARAMETER",
    b"SET_PARAMETER",
    b"REDIRECT",
    b"RECORD",
    b"FLUSH",
    b"QUERY",
];

fn is_known_method_prefix(prefix: &[u8]) -> bool {
    !prefix.is_empty() && KNOWN_METHOD_NAMES.iter().any(|m| m.starts_with(prefix))
}

/// Maps HTTP/RTSP method names to their `llhttp_method` numeric values
/// (`HTTP_ALL_METHOD_MAP`).
fn parse_method(bytes: &[u8]) -> Option<u8> {
    match bytes {
        b"DELETE" => Some(0),
        b"GET" => Some(1),
        b"HEAD" => Some(2),
        b"POST" => Some(3),
        b"PUT" => Some(4),
        b"CONNECT" => Some(5),
        b"OPTIONS" => Some(6),
        b"TRACE" => Some(7),
        b"COPY" => Some(8),
        b"LOCK" => Some(9),
        b"MKCOL" => Some(10),
        b"MOVE" => Some(11),
        b"PROPFIND" => Some(12),
        b"PROPPATCH" => Some(13),
        b"SEARCH" => Some(14),
        b"UNLOCK" => Some(15),
        b"BIND" => Some(16),
        b"REBIND" => Some(17),
        b"UNBIND" => Some(18),
        b"ACL" => Some(19),
        b"REPORT" => Some(20),
        b"MKACTIVITY" => Some(21),
        b"CHECKOUT" => Some(22),
        b"MERGE" => Some(23),
        b"M-SEARCH" => Some(24),
        b"NOTIFY" => Some(25),
        b"SUBSCRIBE" => Some(26),
        b"UNSUBSCRIBE" => Some(27),
        b"PATCH" => Some(28),
        b"PURGE" => Some(29),
        b"MKCALENDAR" => Some(30),
        b"LINK" => Some(31),
        b"UNLINK" => Some(32),
        b"SOURCE" => Some(33),
        b"PRI" => Some(34),
        b"DESCRIBE" => Some(35),
        b"ANNOUNCE" => Some(36),
        b"SETUP" => Some(37),
        b"PLAY" => Some(38),
        b"PAUSE" => Some(39),
        b"TEARDOWN" => Some(40),
        b"GET_PARAMETER" => Some(41),
        b"SET_PARAMETER" => Some(42),
        b"REDIRECT" => Some(43),
        b"RECORD" => Some(44),
        b"FLUSH" => Some(45),
        b"QUERY" => Some(46),
        _ => None,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ccf_rs_http_parser_new(
    kind: CcfHttpParserKind,
    config: CcfHttpParserConfig,
) -> *mut CcfHttpParser {
    match catch_unwind(AssertUnwindSafe(|| {
        Box::into_raw(Box::new(CcfHttpParser::new(kind, config)))
    })) {
        Ok(ptr) => ptr,
        Err(_) => ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccf_rs_http_parser_free(parser: *mut CcfHttpParser) {
    if !parser.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            drop(unsafe { Box::from_raw(parser) });
        }));
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccf_rs_http_parser_set_lenient_chunked_length(
    parser: *mut CcfHttpParser,
    enabled: bool,
) {
    if !parser.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let parser = unsafe { &mut *parser };
            parser.set_lenient_chunked_length(enabled);
        }));
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ccf_rs_http_parser_execute(
    parser: *mut CcfHttpParser,
    data: *const u8,
    len: usize,
    callbacks: *const CcfHttpCallbacks,
) -> CcfHttpExecuteResult {
    if parser.is_null() || callbacks.is_null() {
        return CcfHttpExecuteResult::parse_err(
            c"HPE_INTERNAL",
            c"Null parser or callbacks pointer",
            0,
        );
    }
    if len == 0 {
        return CcfHttpExecuteResult::ok();
    }
    if data.is_null() {
        return CcfHttpExecuteResult::parse_err(
            c"HPE_INTERNAL",
            c"Null data pointer with non-zero length",
            0,
        );
    }

    match catch_unwind(AssertUnwindSafe(|| {
        let parser = unsafe { &mut *parser };
        let input = unsafe { std::slice::from_raw_parts(data, len) };
        let cb = unsafe { &*callbacks };
        let mut sink = FfiSink { cb };
        parser.execute(input, &mut sink)
    })) {
        Ok(res) => res,
        Err(_) => CcfHttpExecuteResult::parse_err(
            c"HPE_INTERNAL",
            c"Unexpected panic in HTTP parser",
            0,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default, Debug)]
    struct RecordedMessage {
        method: Option<u8>,
        url: Vec<u8>,
        status: Option<u16>,
        headers: Vec<(Vec<u8>, Vec<u8>)>,
        body: Vec<u8>,
    }

    #[derive(Default)]
    struct TestSink {
        current: Option<RecordedMessage>,
        completed: Vec<RecordedMessage>,
        abort_on_complete: bool,
    }

    impl EventSink for TestSink {
        fn on_message_begin(&mut self) -> bool {
            assert!(self.current.is_none());
            self.current = Some(RecordedMessage::default());
            true
        }

        fn on_request_head(&mut self, method: u8, url: &[u8]) -> bool {
            let msg = self.current.as_mut().unwrap();
            msg.method = Some(method);
            msg.url.extend_from_slice(url);
            true
        }

        fn on_response_head(&mut self, status_code: u16) -> bool {
            let msg = self.current.as_mut().unwrap();
            msg.status = Some(status_code);
            true
        }

        fn on_header(&mut self, name: &[u8], value: &[u8]) -> bool {
            let msg = self.current.as_mut().unwrap();
            msg.headers.push((name.to_vec(), value.to_vec()));
            true
        }

        fn on_headers_complete(&mut self) -> bool {
            true
        }

        fn on_body(&mut self, data: &[u8]) -> bool {
            let msg = self.current.as_mut().unwrap();
            msg.body.extend_from_slice(data);
            true
        }

        fn on_message_complete(&mut self) -> bool {
            if self.abort_on_complete {
                return false;
            }
            let msg = self.current.take().unwrap();
            self.completed.push(msg);
            true
        }
    }

    fn default_config() -> CcfHttpParserConfig {
        CcfHttpParserConfig {
            max_body_size: 1024 * 1024,
            max_header_size: 16 * 1024,
            max_request_target_size: 16 * 1024,
            max_headers_count: 256,
        }
    }

    fn err_code_str(res: &CcfHttpExecuteResult) -> &str {
        assert!(!res.error_code.is_null());
        unsafe { CStr::from_ptr(res.error_code) }.to_str().unwrap()
    }

    #[test]
    fn parses_pipelined_requests_and_byte_by_byte() {
        let raw = b"POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nbody\
                    GET /b HTTP/1.1\r\nHost: y\r\n\r\n";

        for chunk_size in [raw.len(), 7, 1] {
            let mut parser = CcfHttpParser::new(CcfHttpParserKind::Request, default_config());
            let mut sink = TestSink::default();
            for chunk in raw.chunks(chunk_size) {
                let res = parser.execute(chunk, &mut sink);
                assert_eq!(res.status, CcfHttpStatus::Ok);
            }
            assert_eq!(sink.completed.len(), 2);
            assert_eq!(sink.completed[0].method, Some(3)); // POST
            assert_eq!(sink.completed[0].url, b"/a");
            assert_eq!(sink.completed[0].body, b"body");
            assert_eq!(sink.completed[1].method, Some(1)); // GET
            assert_eq!(sink.completed[1].url, b"/b");
            assert!(sink.completed[1].body.is_empty());
        }
    }

    #[test]
    fn rejects_cl_te_smuggling_unless_lenient() {
        let raw = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n4\r\nbody\r\n0\r\n\r\n";

        let mut strict = CcfHttpParser::new(CcfHttpParserKind::Request, default_config());
        let mut sink = TestSink::default();
        let res = strict.execute(raw, &mut sink);
        assert_eq!(res.status, CcfHttpStatus::ErrParse);
        assert_eq!(err_code_str(&res), "HPE_UNEXPECTED_CONTENT_LENGTH");
        assert!(sink.completed.is_empty());

        let mut lenient = CcfHttpParser::new(CcfHttpParserKind::Request, default_config());
        lenient.set_lenient_chunked_length(true);
        let mut sink = TestSink::default();
        let res = lenient.execute(raw, &mut sink);
        assert_eq!(res.status, CcfHttpStatus::Ok);
        assert_eq!(sink.completed.len(), 1);
        assert_eq!(sink.completed[0].body, b"body");
    }

    #[test]
    fn rejects_duplicate_content_length() {
        let raw = b"POST / HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\nbody";
        let mut parser = CcfHttpParser::new(CcfHttpParserKind::Request, default_config());
        let mut sink = TestSink::default();
        let res = parser.execute(raw, &mut sink);
        assert_eq!(res.status, CcfHttpStatus::ErrParse);
        assert_eq!(err_code_str(&res), "HPE_UNEXPECTED_CONTENT_LENGTH");
    }

    #[test]
    fn rejects_strict_crlf_violations() {
        for terminator in [&b"\r"[..], &b"\r\r"[..], &b"\r\r\n"[..]] {
            let mut raw = b"HTTP/1.1 200 OK".to_vec();
            raw.extend_from_slice(terminator);
            raw.extend_from_slice(b"Content-Length: 4\r\n\r\nbody");
            let mut parser = CcfHttpParser::new(CcfHttpParserKind::Response, default_config());
            let mut sink = TestSink::default();
            let res = parser.execute(&raw, &mut sink);
            assert_eq!(res.status, CcfHttpStatus::ErrParse);
            assert_eq!(err_code_str(&res), "HPE_STRICT");
        }

        let bare_lf = b"POST /\nHTTP/1.1\r\nContent-Length: 0\r\n\r\n";
        let mut parser = CcfHttpParser::new(CcfHttpParserKind::Request, default_config());
        let mut sink = TestSink::default();
        let res = parser.execute(bare_lf, &mut sink);
        assert_eq!(res.status, CcfHttpStatus::ErrParse);
        assert_eq!(err_code_str(&res), "HPE_INVALID_HEADER_TOKEN");
    }

    #[test]
    fn chunked_extensions_and_trailers() {
        let raw = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n\
                    4;ext=\"a\\\"b\\\\c\";flag\r\nbody\r\n\
                    0;last=1\r\nX-Trailer: ok\r\n\r\n";
        for chunk_size in [raw.len(), 1] {
            let mut parser = CcfHttpParser::new(CcfHttpParserKind::Request, default_config());
            let mut sink = TestSink::default();
            for chunk in raw.chunks(chunk_size) {
                let res = parser.execute(chunk, &mut sink);
                assert_eq!(res.status, CcfHttpStatus::Ok);
            }
            assert_eq!(sink.completed.len(), 1);
            assert_eq!(sink.completed[0].body, b"body");
            assert!(
                sink.completed[0]
                    .headers
                    .iter()
                    .any(|(k, v)| k == b"X-Trailer" && v == b"ok")
            );
        }

        for ctrl in [0x01u8, 0x0b, 0x0c, 0x1f, 0x7f] {
            let mut raw = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4;ext=\"val".to_vec();
            raw.push(ctrl);
            raw.extend_from_slice(b"ue\"\r\nbody\r\n0\r\n\r\n");
            let mut parser = CcfHttpParser::new(CcfHttpParserKind::Request, default_config());
            let mut sink = TestSink::default();
            let res = parser.execute(&raw, &mut sink);
            assert_eq!(res.status, CcfHttpStatus::ErrParse);
            assert_eq!(err_code_str(&res), "HPE_STRICT");
        }
    }

    #[test]
    fn enforces_early_target_and_header_limits_on_partial_input() {
        let mut cfg = default_config();
        cfg.max_request_target_size = 8;
        let mut parser = CcfHttpParser::new(CcfHttpParserKind::Request, cfg);
        let mut sink = TestSink::default();
        assert_eq!(parser.execute(b"GET /1234567", &mut sink).status, CcfHttpStatus::Ok);
        let res = parser.execute(b"8", &mut sink);
        assert_eq!(res.status, CcfHttpStatus::ErrTargetTooLong);

        let mut cfg = default_config();
        cfg.max_headers_count = 2;
        let mut parser = CcfHttpParser::new(CcfHttpParserKind::Request, cfg);
        let mut sink = TestSink::default();
        let res = parser.execute(b"GET / HTTP/1.1\r\nA: 1\r\nB: 2\r\nC: 3", &mut sink);
        assert_eq!(res.status, CcfHttpStatus::ErrTooManyHeaders);

        let mut cfg = default_config();
        cfg.max_header_size = 4;
        let mut parser = CcfHttpParser::new(CcfHttpParserKind::Request, cfg);
        let mut sink = TestSink::default();
        let res = parser.execute(b"GET / HTTP/1.1\r\nABCDE", &mut sink);
        assert_eq!(res.status, CcfHttpStatus::ErrHeaderKeyTooLarge);
    }

    #[test]
    fn parses_more_than_stack_cap_headers() {
        let mut raw = b"GET / HTTP/1.1\r\n".to_vec();
        for i in 0..80 {
            raw.extend_from_slice(format!("X-H-{i}: val-{i}\r\n").as_bytes());
        }
        raw.extend_from_slice(b"\r\n");

        let mut parser = CcfHttpParser::new(CcfHttpParserKind::Request, default_config());
        let mut sink = TestSink::default();
        let res = parser.execute(&raw, &mut sink);
        assert_eq!(res.status, CcfHttpStatus::Ok);
        assert_eq!(sink.completed.len(), 1);
        assert_eq!(sink.completed[0].headers.len(), 80);
    }

    #[test]
    fn connection_close_rejects_subsequent_data() {
        let raw = b"GET /first HTTP/1.1\r\nConnection: close \t\r\n\r\nGET /second HTTP/1.1\r\n\r\n";
        let mut parser = CcfHttpParser::new(CcfHttpParserKind::Request, default_config());
        let mut sink = TestSink::default();
        let res = parser.execute(raw, &mut sink);
        assert_eq!(res.status, CcfHttpStatus::ErrParse);
        assert_eq!(err_code_str(&res), "HPE_CLOSED_CONNECTION");
        assert_eq!(sink.completed.len(), 1);
        assert_eq!(sink.completed[0].url, b"/first");
    }

    #[test]
    fn response_without_body_statuses_complete_immediately() {
        for status in [100u16, 101, 204, 304] {
            let raw = format!("HTTP/1.1 {status} OK\r\nX-Test: 1\r\n\r\n");
            let mut parser = CcfHttpParser::new(CcfHttpParserKind::Response, default_config());
            let mut sink = TestSink::default();
            let res = parser.execute(raw.as_bytes(), &mut sink);
            assert_eq!(res.status, CcfHttpStatus::Ok);
            assert_eq!(sink.completed.len(), 1);
            assert_eq!(sink.completed[0].status, Some(status));
        }
    }

    #[test]
    fn rejects_invalid_partial_start_lines_immediately() {
        for b in 0u8..=255 {
            if b.is_ascii_uppercase() || b == b'\r' || b == b'\n' {
                continue;
            }
            let mut parser = CcfHttpParser::new(CcfHttpParserKind::Request, default_config());
            let mut sink = TestSink::default();
            let res = parser.execute(&[b], &mut sink);
            assert_eq!(res.status, CcfHttpStatus::ErrParse, "byte={b:#x}");
        }

        for bad in [
            &b"f"[..],
            b"0",
            b"!",
            b"Z",
            b"GEZ",
            b"GET\r",
            b"\r",
            b"NOTAVERB",
        ] {
            let mut parser = CcfHttpParser::new(CcfHttpParserKind::Request, default_config());
            let mut sink = TestSink::default();
            let res = parser.execute(bad, &mut sink);
            assert_eq!(res.status, CcfHttpStatus::ErrParse, "input={bad:?}");
            assert_eq!(err_code_str(&res), "HPE_INVALID_METHOD", "input={bad:?}");
        }

        for bad_ver in [&b"GET / HTTX"[..], b"GET / HTTP/2", b"POST / HTTP/42.42"] {
            let mut parser = CcfHttpParser::new(CcfHttpParserKind::Request, default_config());
            let mut sink = TestSink::default();
            let res = parser.execute(bad_ver, &mut sink);
            assert_eq!(res.status, CcfHttpStatus::ErrParse, "input={bad_ver:?}");
            assert_eq!(
                err_code_str(&res),
                "HPE_INVALID_VERSION",
                "input={bad_ver:?}"
            );
        }

        let good = b"GET /node/state HTTP/1.1\r\n\r\n";
        for i in 0..good.len() - 1 {
            for replacement in [0x00u8, 0x01u8, good[i].wrapping_add(128)] {
                let mut corrupt = good.to_vec();
                corrupt[i] = replacement;
                let mut parser = CcfHttpParser::new(CcfHttpParserKind::Request, default_config());
                let mut sink = TestSink::default();
                let res = parser.execute(&corrupt, &mut sink);
                assert_eq!(
                    res.status,
                    CcfHttpStatus::ErrParse,
                    "i={i} replacement={replacement:#x} corrupt={corrupt:?}"
                );
            }
        }

        let mut resp_parser = CcfHttpParser::new(CcfHttpParserKind::Response, default_config());
        let mut sink = TestSink::default();
        let res = resp_parser.execute(b"x", &mut sink);
        assert_eq!(res.status, CcfHttpStatus::ErrParse);
        assert_eq!(err_code_str(&res), "HPE_INVALID_VERSION");
    }

    #[test]
    fn callback_abort_propagates() {
        let raw = b"GET / HTTP/1.1\r\n\r\n";
        let mut parser = CcfHttpParser::new(CcfHttpParserKind::Request, default_config());
        let mut sink = TestSink {
            abort_on_complete: true,
            ..Default::default()
        };
        let res = parser.execute(raw, &mut sink);
        assert_eq!(res.status, CcfHttpStatus::ErrCallbackAbort);
    }
}
