// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

//! Experimental Rust API for native CCF applications.
//!
//! A registration function installs endpoint handlers on a [`Registry`], and
//! [`export_app!`] exports it to CCF. Each handler call receives a
//! [`ReadOnlyContext`] or [`WriteContext`], which gives access to the request,
//! the response and raw-byte KV maps in the call's transaction. See
//! `samples/apps/basic_rust` in the CCF repository for a complete application.
//!
//! Handlers may run concurrently, and may be re-executed after a transaction
//! conflict (see [`RetrySafeHandler`]). KV writes are applied only if the
//! response status is 2xx. A handler returns an [`EndpointError`] to send an
//! error response, and `?` on a [`BridgeResult`] sends HTTP 500. Panics are
//! caught and also sent as HTTP 500, which requires `panic = "unwind"`.
//! Current KV operations on signature tables return [`BridgeError::AccessDenied`].

#![deny(missing_docs, rustdoc::broken_intra_doc_links)]

#[cfg(not(panic = "unwind"))]
compile_error!(
    "ccf-app requires panic = \"unwind\" because its C ABI catches panics at the boundary"
);

use std::cell::Cell;
use std::ffi::c_void;
use std::marker::PhantomData;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::NonNull;
use std::slice;
use std::sync::Once;

#[doc(hidden)]
pub const ABI_VERSION: u32 = 1;

#[doc(hidden)]
#[repr(C)]
pub struct RawRegistry {
    _private: [u8; 0],
}

#[doc(hidden)]
#[repr(C)]
pub struct RawEndpointContext {
    _private: [u8; 0],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RawSlice {
    data: *const u8,
    len: usize,
}

#[repr(i32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RawResult {
    Ok = 0,
    NotFound = 1,
    InvalidArgument = 2,
    ReadOnly = 3,
    InternalError = 4,
    AccessDenied = 5,
}

#[repr(i32)]
#[derive(Clone, Copy)]
enum RawAuth {
    None = 0,
    UserCert = 1,
}

type RawHandler = unsafe extern "C" fn(*mut c_void, *mut RawEndpointContext) -> i32;
type RawDrop = unsafe extern "C" fn(*mut c_void);
type RawCopyValueFn = unsafe extern "C" fn(*mut c_void, *const u8, usize);
type RawDirectGetFn = unsafe extern "C" fn(
    *const c_void,
    *mut c_void,
    u8,
    *const u8,
    usize,
    *const u8,
    usize,
    *mut c_void,
    RawCopyValueFn,
    *mut u64,
    *mut u64,
    *mut u8,
) -> u8;
type RawDirectHasFn = unsafe extern "C" fn(
    *const c_void,
    *mut c_void,
    u8,
    *const u8,
    usize,
    *const u8,
    usize,
    *mut i32,
    *mut u64,
    *mut u64,
    *mut u8,
) -> u8;
type RawDirectWriteFn = unsafe extern "C" fn(
    *const c_void,
    *mut c_void,
    u8,
    *const u8,
    usize,
    *const u8,
    usize,
    *const u8,
    usize,
    *mut u64,
    *mut u64,
    *mut u8,
) -> u8;

#[repr(C)]
#[derive(Clone, Copy)]
struct RawDirectKv {
    store: *const c_void,
    tx: *mut c_void,
    read_only: u8,
    snap_ver: *mut u64,
    commit_view: *mut u64,
    has_snap: *mut u8,
    compacted_conflict: *mut u8,
    get: Option<RawDirectGetFn>,
    has: Option<RawDirectHasFn>,
    write: Option<RawDirectWriteFn>,
}

impl RawDirectKv {
    fn empty() -> Self {
        Self {
            store: std::ptr::null(),
            tx: std::ptr::null_mut(),
            read_only: 0,
            snap_ver: std::ptr::null_mut(),
            commit_view: std::ptr::null_mut(),
            has_snap: std::ptr::null_mut(),
            compacted_conflict: std::ptr::null_mut(),
            get: None,
            has: None,
            write: None,
        }
    }
}

// Keep status discriminants in sync with src/kv/rust_kv_ffi.h.
const KV_STATUS_OK: u8 = 0;
const KV_STATUS_INVALID_REQUEST: u8 = 3;
const KV_STATUS_UNAVAILABLE: u8 = 4;
const KV_STATUS_MISSING: u8 = 6;
const KV_STATUS_READ_ONLY: u8 = 7;

unsafe extern "C" fn copy_into_vec(ctx: *mut c_void, data: *const u8, len: usize) {
    if len != 0 {
        // SAFETY: ctx points to a live Vec<u8> owned by the caller of get().
        let dst = unsafe { &mut *(ctx.cast::<Vec<u8>>()) };
        // SAFETY: data/len is a valid readable slice for this callback.
        dst.extend_from_slice(unsafe { slice::from_raw_parts(data, len) });
    }
}

#[cfg(not(test))]
mod ffi {
    use super::*;

    unsafe extern "C" {
        pub fn ccf_rust_get_abi_version() -> u32;
        pub fn ccf_rust_register_endpoint(
            registry: *mut RawRegistry,
            path: RawSlice,
            method: RawSlice,
            auth: RawAuth,
            read_only: i32,
            callback: RawHandler,
            drop: RawDrop,
            user_data: *mut c_void,
        ) -> i32;
        pub fn ccf_rust_request_body(ctx: *mut RawEndpointContext, body: *mut RawSlice) -> i32;
        pub fn ccf_rust_request_query(ctx: *mut RawEndpointContext, query: *mut RawSlice) -> i32;
        pub fn ccf_rust_request_path_param(
            ctx: *mut RawEndpointContext,
            name: RawSlice,
            value: *mut RawSlice,
        ) -> i32;
        pub fn ccf_rust_request_header(
            ctx: *mut RawEndpointContext,
            name: RawSlice,
            value: *mut RawSlice,
        ) -> i32;
        pub fn ccf_rust_response_status(ctx: *mut RawEndpointContext, status: u16) -> i32;
        pub fn ccf_rust_response_header(
            ctx: *mut RawEndpointContext,
            name: RawSlice,
            value: RawSlice,
        ) -> i32;
        pub fn ccf_rust_response_body(ctx: *mut RawEndpointContext, body: RawSlice) -> i32;
        pub fn ccf_rust_response_error(
            ctx: *mut RawEndpointContext,
            status: u16,
            code: RawSlice,
            message: RawSlice,
        ) -> i32;
        pub fn ccf_rust_kv_get(
            ctx: *mut RawEndpointContext,
            map_name: RawSlice,
            key: RawSlice,
            value: *mut RawSlice,
        ) -> i32;
        pub fn ccf_rust_kv_has(
            ctx: *mut RawEndpointContext,
            map_name: RawSlice,
            key: RawSlice,
            present: *mut i32,
        ) -> i32;
        pub fn ccf_rust_kv_put(
            ctx: *mut RawEndpointContext,
            map_name: RawSlice,
            key: RawSlice,
            value: RawSlice,
        ) -> i32;
        pub fn ccf_rust_kv_remove(
            ctx: *mut RawEndpointContext,
            map_name: RawSlice,
            key: RawSlice,
        ) -> i32;
        pub fn ccf_rust_kv_direct_access(
            ctx: *mut RawEndpointContext,
            direct: *mut RawDirectKv,
        ) -> i32;
    }
}

#[cfg(test)]
mod ffi {
    use super::*;

    pub unsafe extern "C" fn ccf_rust_get_abi_version() -> u32 {
        ABI_VERSION
    }

    pub unsafe extern "C" fn ccf_rust_register_endpoint(
        _registry: *mut RawRegistry,
        _path: RawSlice,
        _method: RawSlice,
        _auth: RawAuth,
        _read_only: i32,
        _callback: RawHandler,
        _drop: RawDrop,
        _user_data: *mut c_void,
    ) -> i32 {
        RawResult::InternalError as i32
    }

    macro_rules! failing_ffi {
        ($name:ident($($arg:ident: $ty:ty),* $(,)?)) => {
            pub unsafe extern "C" fn $name($($arg: $ty),*) -> i32 {
                $(let _ = $arg;)*
                RawResult::InternalError as i32
            }
        };
    }

    failing_ffi!(ccf_rust_request_body(ctx: *mut RawEndpointContext, body: *mut RawSlice));
    failing_ffi!(ccf_rust_request_query(ctx: *mut RawEndpointContext, query: *mut RawSlice));
    failing_ffi!(
        ccf_rust_request_path_param(
            ctx: *mut RawEndpointContext,
            name: RawSlice,
            value: *mut RawSlice,
        )
    );
    failing_ffi!(
        ccf_rust_request_header(ctx: *mut RawEndpointContext, name: RawSlice, value: *mut RawSlice)
    );
    failing_ffi!(ccf_rust_response_status(ctx: *mut RawEndpointContext, status: u16));
    failing_ffi!(
        ccf_rust_response_header(ctx: *mut RawEndpointContext, name: RawSlice, value: RawSlice)
    );
    failing_ffi!(ccf_rust_response_body(ctx: *mut RawEndpointContext, body: RawSlice));
    failing_ffi!(
        ccf_rust_response_error(
            ctx: *mut RawEndpointContext,
            status: u16,
            code: RawSlice,
            message: RawSlice,
        )
    );
    failing_ffi!(
        ccf_rust_kv_get(
            ctx: *mut RawEndpointContext,
            map_name: RawSlice,
            key: RawSlice,
            value: *mut RawSlice,
        )
    );
    failing_ffi!(
        ccf_rust_kv_has(
            ctx: *mut RawEndpointContext,
            map_name: RawSlice,
            key: RawSlice,
            present: *mut i32,
        )
    );
    failing_ffi!(
        ccf_rust_kv_put(
            ctx: *mut RawEndpointContext,
            map_name: RawSlice,
            key: RawSlice,
            value: RawSlice,
        )
    );
    failing_ffi!(
        ccf_rust_kv_remove(ctx: *mut RawEndpointContext, map_name: RawSlice, key: RawSlice)
    );
    failing_ffi!(ccf_rust_kv_direct_access(ctx: *mut RawEndpointContext, direct: *mut RawDirectKv));
}

fn raw_slice(value: &[u8]) -> RawSlice {
    RawSlice {
        data: value.as_ptr(),
        len: value.len(),
    }
}

fn raw_str(value: &str) -> RawSlice {
    raw_slice(value.as_bytes())
}

fn decode_result(result: i32) -> Result<(), BridgeError> {
    match result {
        value if value == RawResult::Ok as i32 => Ok(()),
        value if value == RawResult::NotFound as i32 => Err(BridgeError::NotFound),
        value if value == RawResult::InvalidArgument as i32 => Err(BridgeError::InvalidArgument),
        value if value == RawResult::ReadOnly as i32 => Err(BridgeError::ReadOnly),
        value if value == RawResult::AccessDenied as i32 => Err(BridgeError::AccessDenied),
        _ => Err(BridgeError::Internal),
    }
}

unsafe fn borrowed_slice<'a>(value: RawSlice) -> &'a [u8] {
    if value.len == 0 {
        &[]
    } else {
        // SAFETY: The C++ bridge guarantees that successful output slices are
        // valid until the next bridge call on this callback context.
        unsafe { slice::from_raw_parts(value.data, value.len) }
    }
}

/// Failure of an SDK call into CCF.
///
/// Conversion to [`EndpointError`], as by `?` in a handler, always gives
/// HTTP 500.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BridgeError {
    /// A value was not found. Lookups report this as `None` or `false` instead.
    NotFound,
    /// CCF rejected an argument, such as an empty map name, an unknown status
    /// or an invalid header.
    InvalidArgument,
    /// A write was attempted in a read-only transaction.
    ReadOnly,
    /// CCF failed the operation, or returned invalid UTF-8 where a string was
    /// expected.
    Internal,
    /// The SDK and CCF were built with different ABI versions.
    AbiMismatch,
    /// Current transactions cannot access `public:ccf.internal.signatures`,
    /// `public:ccf.internal.cose_signatures` or `public:ccf.internal.tree`.
    /// This applies even if the map or key does not exist.
    AccessDenied,
}

/// Result of an SDK call into CCF.
pub type BridgeResult<T> = Result<T, BridgeError>;

/// Authentication policy for an endpoint.
///
/// Handlers cannot access the authenticated identity.
#[derive(Clone, Copy, Debug)]
pub enum Auth {
    /// No authentication.
    None,
    /// Require a client certificate that is registered as a CCF user and within
    /// its validity period.
    UserCert,
}

impl Auth {
    fn raw(self) -> RawAuth {
        match self {
            Self::None => RawAuth::None,
            Self::UserCert => RawAuth::UserCert,
        }
    }
}

/// Error response returned by a handler.
///
/// CCF sends an OData JSON error with this code and message, which are visible
/// to the client and may be empty. A status that is not a known HTTP status of
/// 400 or above is sent as HTTP 500.
///
/// ```
/// use ccf_app::EndpointError;
///
/// let error = EndpointError::new(404, "ResourceNotFound", "No such key");
/// assert_eq!(error.status, 404);
/// ```
#[derive(Clone, Debug)]
pub struct EndpointError {
    /// HTTP status.
    pub status: u16,
    /// Error code, such as `"ResourceNotFound"`.
    pub code: String,
    /// Error message.
    pub message: String,
}

impl EndpointError {
    /// Create an error. The status is only checked when the response is sent.
    pub fn new(status: u16, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            status,
            code: code.into(),
            message: message.into(),
        }
    }

    /// Create an HTTP 500 error with code `"InternalError"`.
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(500, "InternalError", message)
    }
}

/// Convert to an HTTP 500 `InternalError`, so that `?` can be used in handlers.
///
/// ```
/// use ccf_app::{BridgeError, EndpointError};
///
/// let error = EndpointError::from(BridgeError::InvalidArgument);
/// assert_eq!(error.status, 500);
/// assert_eq!(error.message, "CCF bridge error: InvalidArgument");
/// ```
impl From<BridgeError> for EndpointError {
    fn from(error: BridgeError) -> Self {
        Self::internal(format!("CCF bridge error: {error:?}"))
    }
}

/// Result of a handler: `Ok` keeps the response set by the handler, and `Err`
/// replaces it with an error response.
pub type EndpointResult = Result<(), EndpointError>;

/// Optional conversion between application values and KV bytes.
///
/// Maps never apply a codec implicitly. The encoding is part of the
/// application's ledger format.
///
/// ```
/// use ccf_app::Codec;
///
/// struct BigEndianU32;
///
/// impl Codec<u32> for BigEndianU32 {
///     type Error = std::array::TryFromSliceError;
///
///     fn encode(value: &u32) -> Result<Vec<u8>, Self::Error> {
///         Ok(value.to_be_bytes().to_vec())
///     }
///
///     fn decode(bytes: &[u8]) -> Result<u32, Self::Error> {
///         Ok(u32::from_be_bytes(bytes.try_into()?))
///     }
/// }
///
/// let bytes = BigEndianU32::encode(&42).unwrap();
/// assert_eq!(BigEndianU32::decode(&bytes).unwrap(), 42);
/// assert!(BigEndianU32::decode(&[42]).is_err());
/// ```
pub trait Codec<T> {
    /// Encoding or decoding error.
    type Error;

    /// Encode a value as bytes.
    fn encode(value: &T) -> Result<Vec<u8>, Self::Error>;
    /// Decode a value from bytes.
    fn decode(value: &[u8]) -> Result<T, Self::Error>;
}

#[derive(Clone, Copy)]
enum DirectKvState {
    Unchecked,
    Unavailable,
    Direct(RawDirectKv),
}

struct Context<'a> {
    raw: NonNull<RawEndpointContext>,
    direct: DirectKvState,
    _lifetime: PhantomData<&'a mut RawEndpointContext>,
}

impl Context<'_> {
    fn direct_kv(&mut self) -> Option<RawDirectKv> {
        match self.direct {
            DirectKvState::Direct(d) => Some(d),
            DirectKvState::Unavailable => None,
            DirectKvState::Unchecked => {
                let mut d = RawDirectKv::empty();
                // SAFETY: raw is valid for the handler callback and d is writable.
                let res = unsafe { ffi::ccf_rust_kv_direct_access(self.raw.as_ptr(), &mut d) };
                if res == RawResult::Ok as i32
                    && !d.store.is_null()
                    && !d.tx.is_null()
                    && !d.snap_ver.is_null()
                    && !d.commit_view.is_null()
                    && !d.has_snap.is_null()
                    && !d.compacted_conflict.is_null()
                    && d.get.is_some()
                    && d.has.is_some()
                    && d.write.is_some()
                {
                    self.direct = DirectKvState::Direct(d);
                    Some(d)
                } else {
                    self.direct = DirectKvState::Unavailable;
                    None
                }
            }
        }
    }

    fn decode_direct_error(d: &RawDirectKv, status: u8) -> BridgeError {
        match status {
            KV_STATUS_UNAVAILABLE => {
                // SAFETY: compacted_conflict points to stack storage in the C++
                // bridge frame, live for the duration of the callback.
                unsafe { *d.compacted_conflict = 1 };
                BridgeError::Internal
            }
            KV_STATUS_INVALID_REQUEST => BridgeError::InvalidArgument,
            KV_STATUS_READ_ONLY => BridgeError::ReadOnly,
            _ => BridgeError::Internal,
        }
    }
    fn body(&self) -> BridgeResult<&[u8]> {
        let mut value = RawSlice {
            data: std::ptr::null(),
            len: 0,
        };
        // SAFETY: raw is valid for the handler callback and value is writable.
        decode_result(unsafe { ffi::ccf_rust_request_body(self.raw.as_ptr(), &mut value) })?;
        // SAFETY: The returned body is owned by the request and outlives self.
        Ok(unsafe { borrowed_slice(value) })
    }

    fn query(&self) -> BridgeResult<&str> {
        let mut value = RawSlice {
            data: std::ptr::null(),
            len: 0,
        };
        // SAFETY: raw is valid for the handler callback and value is writable.
        decode_result(unsafe { ffi::ccf_rust_request_query(self.raw.as_ptr(), &mut value) })?;
        // SAFETY: The returned query is owned by the request and outlives self.
        let bytes = unsafe { borrowed_slice(value) };
        std::str::from_utf8(bytes).map_err(|_| BridgeError::Internal)
    }

    fn copied_optional(
        &mut self,
        name: &str,
        get: unsafe extern "C" fn(*mut RawEndpointContext, RawSlice, *mut RawSlice) -> i32,
    ) -> BridgeResult<Option<Vec<u8>>> {
        let mut value = RawSlice {
            data: std::ptr::null(),
            len: 0,
        };
        // SAFETY: raw is valid for the callback and all pointers remain valid
        // for this call.
        match decode_result(unsafe { get(self.raw.as_ptr(), raw_str(name), &mut value) }) {
            Ok(()) => {
                // SAFETY: The bridge returned a valid scratch slice.
                Ok(Some(unsafe { borrowed_slice(value) }.to_vec()))
            }
            Err(BridgeError::NotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn path_param(&mut self, name: &str) -> BridgeResult<Option<String>> {
        self.copied_optional(name, ffi::ccf_rust_request_path_param)?
            .map(|value| String::from_utf8(value).map_err(|_| BridgeError::Internal))
            .transpose()
    }

    fn header(&mut self, name: &str) -> BridgeResult<Option<Vec<u8>>> {
        self.copied_optional(name, ffi::ccf_rust_request_header)
    }

    fn set_status(&mut self, status: u16) -> BridgeResult<()> {
        // SAFETY: raw is valid for the callback.
        decode_result(unsafe { ffi::ccf_rust_response_status(self.raw.as_ptr(), status) })
    }

    fn set_header(&mut self, name: &str, value: &str) -> BridgeResult<()> {
        // SAFETY: raw and both strings are valid for this call.
        decode_result(unsafe {
            ffi::ccf_rust_response_header(self.raw.as_ptr(), raw_str(name), raw_str(value))
        })
    }

    fn set_body(&mut self, body: &[u8]) -> BridgeResult<()> {
        // SAFETY: raw and body are valid for this call.
        decode_result(unsafe { ffi::ccf_rust_response_body(self.raw.as_ptr(), raw_slice(body)) })
    }

    fn set_error(&mut self, error: &EndpointError) -> BridgeResult<()> {
        // SAFETY: raw and all strings are valid for this call.
        decode_result(unsafe {
            ffi::ccf_rust_response_error(
                self.raw.as_ptr(),
                error.status,
                raw_str(&error.code),
                raw_str(&error.message),
            )
        })
    }

    fn is_signature_table(map_name: &str) -> bool {
        matches!(
            map_name,
            "public:ccf.internal.signatures"
                | "public:ccf.internal.cose_signatures"
                | "public:ccf.internal.tree"
        )
    }

    fn get(&mut self, map_name: &str, key: &[u8]) -> BridgeResult<Option<Vec<u8>>> {
        if Self::is_signature_table(map_name) {
            return Err(BridgeError::AccessDenied);
        }
        if let Some(d) = self.direct_kv() {
            let mut out = Vec::new();
            let get_fn = d.get.unwrap();
            // SAFETY: DirectKv pointers come from the live C++ endpoint frame
            // and out/copy_into_vec are valid for the duration of this call.
            let status = unsafe {
                get_fn(
                    d.store,
                    d.tx,
                    d.read_only,
                    map_name.as_ptr(),
                    map_name.len(),
                    key.as_ptr(),
                    key.len(),
                    (&mut out as *mut Vec<u8>).cast::<c_void>(),
                    copy_into_vec,
                    d.snap_ver,
                    d.commit_view,
                    d.has_snap,
                )
            };
            return match status {
                KV_STATUS_OK => Ok(Some(out)),
                KV_STATUS_MISSING => Ok(None),
                other => Err(Self::decode_direct_error(&d, other)),
            };
        }
        let mut value = RawSlice {
            data: std::ptr::null(),
            len: 0,
        };
        // SAFETY: raw and input buffers are valid for this call.
        match decode_result(unsafe {
            ffi::ccf_rust_kv_get(
                self.raw.as_ptr(),
                raw_str(map_name),
                raw_slice(key),
                &mut value,
            )
        }) {
            Ok(()) => {
                // SAFETY: The bridge returned a valid scratch slice.
                Ok(Some(unsafe { borrowed_slice(value) }.to_vec()))
            }
            Err(BridgeError::NotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn has(&mut self, map_name: &str, key: &[u8]) -> BridgeResult<bool> {
        if Self::is_signature_table(map_name) {
            return Err(BridgeError::AccessDenied);
        }
        if let Some(d) = self.direct_kv() {
            let mut present = 0;
            let has_fn = d.has.unwrap();
            // SAFETY: DirectKv pointers and out_present are valid for this call.
            let status = unsafe {
                has_fn(
                    d.store,
                    d.tx,
                    d.read_only,
                    map_name.as_ptr(),
                    map_name.len(),
                    key.as_ptr(),
                    key.len(),
                    &mut present,
                    d.snap_ver,
                    d.commit_view,
                    d.has_snap,
                )
            };
            return match status {
                KV_STATUS_OK => Ok(present != 0),
                other => Err(Self::decode_direct_error(&d, other)),
            };
        }
        let mut present = 0;
        // SAFETY: raw and input buffers are valid for this call.
        decode_result(unsafe {
            ffi::ccf_rust_kv_has(
                self.raw.as_ptr(),
                raw_str(map_name),
                raw_slice(key),
                &mut present,
            )
        })?;
        Ok(present != 0)
    }

    fn put(&mut self, map_name: &str, key: &[u8], value: &[u8]) -> BridgeResult<()> {
        if Self::is_signature_table(map_name) {
            return Err(BridgeError::AccessDenied);
        }
        if let Some(d) = self.direct_kv() {
            let write_fn = d.write.unwrap();
            // SAFETY: DirectKv pointers and input slices are valid for this call.
            let status = unsafe {
                write_fn(
                    d.store,
                    d.tx,
                    d.read_only,
                    map_name.as_ptr(),
                    map_name.len(),
                    key.as_ptr(),
                    key.len(),
                    value.as_ptr(),
                    value.len(),
                    d.snap_ver,
                    d.commit_view,
                    d.has_snap,
                )
            };
            return match status {
                KV_STATUS_OK => Ok(()),
                other => Err(Self::decode_direct_error(&d, other)),
            };
        }
        // SAFETY: raw and input buffers are valid for this call.
        decode_result(unsafe {
            ffi::ccf_rust_kv_put(
                self.raw.as_ptr(),
                raw_str(map_name),
                raw_slice(key),
                raw_slice(value),
            )
        })
    }

    fn remove(&mut self, map_name: &str, key: &[u8]) -> BridgeResult<()> {
        if Self::is_signature_table(map_name) {
            return Err(BridgeError::AccessDenied);
        }
        if let Some(d) = self.direct_kv() {
            let write_fn = d.write.unwrap();
            // SAFETY: DirectKv pointers and key slice are valid; null/0 value encodes removal.
            let status = unsafe {
                write_fn(
                    d.store,
                    d.tx,
                    d.read_only,
                    map_name.as_ptr(),
                    map_name.len(),
                    key.as_ptr(),
                    key.len(),
                    std::ptr::null(),
                    0,
                    d.snap_ver,
                    d.commit_view,
                    d.has_snap,
                )
            };
            return match status {
                KV_STATUS_OK => Ok(()),
                other => Err(Self::decode_direct_error(&d, other)),
            };
        }
        // SAFETY: raw and input buffers are valid for this call.
        decode_result(unsafe {
            ffi::ccf_rust_kv_remove(self.raw.as_ptr(), raw_str(map_name), raw_slice(key))
        })
    }
}

/// Request, response and read-only KV access for one call of a
/// [`Registry::read_only`] handler.
///
/// Maps cannot be written:
///
/// ```compile_fail,E0599
/// use ccf_app::{EndpointResult, ReadOnlyContext};
///
/// fn write_in_read_only_handler(context: &mut ReadOnlyContext<'_>) -> EndpointResult {
///     context.map("records").put(b"key", b"value")?;
///     Ok(())
/// }
/// ```
pub struct ReadOnlyContext<'a>(Context<'a>);

impl<'ctx> ReadOnlyContext<'ctx> {
    /// Borrow the raw request body. Copy it before calling a `&mut self` method
    /// if it is still needed.
    pub fn body(&self) -> BridgeResult<&[u8]> {
        self.0.body()
    }

    /// Borrow the raw query string, without the leading `?` and not
    /// percent-decoded.
    pub fn query(&self) -> BridgeResult<&str> {
        self.0.query()
    }

    /// Copy the decoded path parameter `name`, such as `"key"` for
    /// `/records/{key}`, or `None` if it is absent.
    pub fn path_param(&mut self, name: &str) -> BridgeResult<Option<String>> {
        self.0.path_param(name)
    }

    /// Copy the raw value of the request header `name`, which must be
    /// lowercase, or `None` if it is absent.
    pub fn header(&mut self, name: &str) -> BridgeResult<Option<Vec<u8>>> {
        self.0.header(name)
    }

    /// Set the response status. Unknown statuses are rejected with
    /// [`BridgeError::InvalidArgument`].
    pub fn set_status(&mut self, status: u16) -> BridgeResult<()> {
        self.0.set_status(status)
    }

    /// Set a response header. Invalid names and values, including any
    /// containing CR or LF, are rejected with [`BridgeError::InvalidArgument`].
    pub fn set_header(&mut self, name: &str, value: &str) -> BridgeResult<()> {
        self.0.set_header(name, value)
    }

    /// Set the raw response body.
    pub fn set_body(&mut self, body: &[u8]) -> BridgeResult<()> {
        self.0.set_body(body)
    }

    /// Access the map `name` in this call's transaction.
    pub fn map<'a>(&'a mut self, name: &'a str) -> ReadOnlyMap<'a, 'ctx> {
        ReadOnlyMap {
            context: &mut self.0,
            name,
        }
    }
}

/// Request, response and read-write KV access for one call of a
/// [`Registry::read_write`] handler.
///
/// Borrowed request data must be copied before calling a `&mut self` method,
/// and cannot outlive the context:
///
/// ```compile_fail,E0502
/// use ccf_app::{EndpointResult, WriteContext};
///
/// fn echo(context: &mut WriteContext<'_>) -> EndpointResult {
///     let body = context.body()?;
///     context.set_body(body)?;
///     Ok(())
/// }
/// ```
///
/// ```compile_fail
/// use ccf_app::WriteContext;
///
/// fn retain_body(context: &WriteContext<'_>) -> &'static [u8] {
///     context.body().unwrap()
/// }
/// ```
pub struct WriteContext<'a>(Context<'a>);

impl<'ctx> WriteContext<'ctx> {
    /// Borrow the raw request body. Copy it before calling a `&mut self` method
    /// if it is still needed.
    pub fn body(&self) -> BridgeResult<&[u8]> {
        self.0.body()
    }

    /// Borrow the raw query string, without the leading `?` and not
    /// percent-decoded.
    pub fn query(&self) -> BridgeResult<&str> {
        self.0.query()
    }

    /// Copy the decoded path parameter `name`, such as `"key"` for
    /// `/records/{key}`, or `None` if it is absent.
    pub fn path_param(&mut self, name: &str) -> BridgeResult<Option<String>> {
        self.0.path_param(name)
    }

    /// Copy the raw value of the request header `name`, which must be
    /// lowercase, or `None` if it is absent.
    pub fn header(&mut self, name: &str) -> BridgeResult<Option<Vec<u8>>> {
        self.0.header(name)
    }

    /// Set the response status. Unknown statuses are rejected with
    /// [`BridgeError::InvalidArgument`].
    pub fn set_status(&mut self, status: u16) -> BridgeResult<()> {
        self.0.set_status(status)
    }

    /// Set a response header. Invalid names and values, including any
    /// containing CR or LF, are rejected with [`BridgeError::InvalidArgument`].
    pub fn set_header(&mut self, name: &str, value: &str) -> BridgeResult<()> {
        self.0.set_header(name, value)
    }

    /// Set the raw response body.
    pub fn set_body(&mut self, body: &[u8]) -> BridgeResult<()> {
        self.0.set_body(body)
    }

    /// Access the map `name` in this call's transaction.
    pub fn map<'a>(&'a mut self, name: &'a str) -> Map<'a, 'ctx> {
        Map {
            context: &mut self.0,
            name,
        }
    }
}

/// Read-only access to a raw-byte KV map, from [`ReadOnlyContext::map`].
///
/// Operations on restricted maps return [`BridgeError::AccessDenied`].
pub struct ReadOnlyMap<'a, 'ctx> {
    context: &'a mut Context<'ctx>,
    name: &'a str,
}

impl ReadOnlyMap<'_, '_> {
    /// Copy the value of `key`, or `None` if it is absent.
    pub fn get(&mut self, key: &[u8]) -> BridgeResult<Option<Vec<u8>>> {
        self.context.get(self.name, key)
    }

    /// Check whether `key` is present.
    pub fn has(&mut self, key: &[u8]) -> BridgeResult<bool> {
        self.context.has(self.name, key)
    }
}

/// Read-write access to a raw-byte KV map, from [`WriteContext::map`].
///
/// Writes are visible to later reads in the same transaction, and are applied
/// only if the response status is 2xx.
/// Operations on restricted maps return [`BridgeError::AccessDenied`].
pub struct Map<'a, 'ctx> {
    context: &'a mut Context<'ctx>,
    name: &'a str,
}

impl Map<'_, '_> {
    /// Copy the value of `key`, or `None` if it is absent.
    pub fn get(&mut self, key: &[u8]) -> BridgeResult<Option<Vec<u8>>> {
        self.context.get(self.name, key)
    }

    /// Check whether `key` is present.
    pub fn has(&mut self, key: &[u8]) -> BridgeResult<bool> {
        self.context.has(self.name, key)
    }

    /// Write `value` to `key`.
    pub fn put(&mut self, key: &[u8], value: &[u8]) -> BridgeResult<()> {
        self.context.put(self.name, key, value)
    }

    /// Remove `key`, if it is present.
    pub fn remove(&mut self, key: &[u8]) -> BridgeResult<()> {
        self.context.remove(self.name, key)
    }
}

/// Marker trait for endpoint handlers, which CCF may re-execute.
///
/// Handlers may run concurrently, and CCF may discard a transaction and
/// re-execute its handler after a conflict. The transaction's KV changes and
/// response are discarded, so any other side effects must be safe to repeat.
/// This trait is implemented for all `Send + Sync` types, so the compiler
/// cannot check this.
pub trait RetrySafeHandler: Send + Sync {}

impl<T> RetrySafeHandler for T where T: Send + Sync {}

trait ReadHandler:
    for<'a> Fn(&mut ReadOnlyContext<'a>) -> EndpointResult + RetrySafeHandler + 'static
{
}

impl<T> ReadHandler for T where
    T: for<'a> Fn(&mut ReadOnlyContext<'a>) -> EndpointResult + RetrySafeHandler + 'static
{
}

trait WriteHandler:
    for<'a> Fn(&mut WriteContext<'a>) -> EndpointResult + RetrySafeHandler + 'static
{
}

impl<T> WriteHandler for T where
    T: for<'a> Fn(&mut WriteContext<'a>) -> EndpointResult + RetrySafeHandler + 'static
{
}

enum Handler {
    Read(Box<dyn ReadHandler>),
    Write(Box<dyn WriteHandler>),
}

thread_local! {
    static IN_APP_CALLBACK: Cell<bool> = const { Cell::new(false) };
}

fn in_app_callback() -> bool {
    // The hook may run while this thread's locals are being destroyed.
    IN_APP_CALLBACK.try_with(Cell::get).unwrap_or(false)
}

/// Runs application code, catching any panic at the ABI boundary.
fn catch_app_panic<R>(f: impl FnOnce() -> R) -> std::thread::Result<R> {
    struct Restore(bool);

    impl Drop for Restore {
        fn drop(&mut self) {
            IN_APP_CALLBACK.set(self.0);
        }
    }

    let _restore = Restore(IN_APP_CALLBACK.replace(true));
    catch_unwind(AssertUnwindSafe(f))
}

/// Stops panics raised by application callbacks from being reported.
///
/// Rust's default hook writes panic messages, which may contain request or KV
/// data, to the node's stderr, which is visible to the host. These panics are
/// contained by `catch_app_panic`, and handler panics are reported to the
/// caller as HTTP 500 errors. Other panics, including those raised by CCF's own
/// Rust code, which may share this process-wide hook, are passed to the
/// previously installed hook.
fn install_panic_hook() {
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if !in_app_callback() {
                previous(info);
            }
        }));
    });
}

unsafe extern "C" fn invoke_handler(
    user_data: *mut c_void,
    raw_context: *mut RawEndpointContext,
) -> i32 {
    if user_data.is_null() || raw_context.is_null() {
        return RawResult::InvalidArgument as i32;
    }

    // SAFETY: The registry owns this Handler until it invokes drop_handler.
    let handler = unsafe { &*(user_data.cast::<Handler>()) };
    // SAFETY: The null guard above validated raw_context.
    let raw = unsafe { NonNull::new_unchecked(raw_context) };

    let result = catch_app_panic(|| match handler {
        Handler::Read(handler) => handler(&mut ReadOnlyContext(Context {
            raw,
            direct: DirectKvState::Unchecked,
            _lifetime: PhantomData,
        })),
        Handler::Write(handler) => handler(&mut WriteContext(Context {
            raw,
            direct: DirectKvState::Unchecked,
            _lifetime: PhantomData,
        })),
    });

    let endpoint_error = match result {
        Ok(Ok(())) => return RawResult::Ok as i32,
        Ok(Err(error)) => error,
        Err(_) => EndpointError::internal("Rust endpoint panicked"),
    };

    let mut context = Context {
        raw,
        direct: DirectKvState::Unavailable,
        _lifetime: PhantomData,
    };
    match context.set_error(&endpoint_error) {
        Ok(()) => RawResult::Ok as i32,
        Err(_) => RawResult::InternalError as i32,
    }
}

unsafe extern "C" fn drop_handler(user_data: *mut c_void) {
    if !user_data.is_null() {
        let _ = catch_app_panic(|| {
            // SAFETY: The pointer was created by Box::into_raw during endpoint
            // registration and is dropped exactly once by the C++ registry.
            drop(unsafe { Box::from_raw(user_data.cast::<Handler>()) });
        });
    }
}

/// Endpoint registry, passed to the function exported with [`export_app!`].
pub struct Registry {
    raw: NonNull<RawRegistry>,
}

impl Registry {
    #[doc(hidden)]
    /// # Safety
    ///
    /// `raw` must point to the live C++ registry passed to
    /// `ccf_rust_app_register` and may not outlive that call.
    pub unsafe fn from_raw(raw: *mut RawRegistry) -> BridgeResult<Self> {
        if unsafe { ffi::ccf_rust_get_abi_version() } != ABI_VERSION {
            return Err(BridgeError::AbiMismatch);
        }
        NonNull::new(raw)
            .map(|raw| Self { raw })
            .ok_or(BridgeError::InvalidArgument)
    }

    /// Register a handler with read-only KV access.
    ///
    /// `path` excludes the `/app` prefix and may contain parameters, such as
    /// `/records/{key}`. `method` is an HTTP method, such as `"GET"`. Returns
    /// [`BridgeError::InvalidArgument`] if either is empty, or
    /// [`BridgeError::Internal`] if CCF rejects the endpoint.
    pub fn read_only<F>(
        &mut self,
        path: &str,
        method: &str,
        auth: Auth,
        handler: F,
    ) -> BridgeResult<()>
    where
        F: for<'a> Fn(&mut ReadOnlyContext<'a>) -> EndpointResult + RetrySafeHandler + 'static,
    {
        self.register(path, method, auth, Handler::Read(Box::new(handler)))
    }

    /// Register a handler with read-write KV access.
    ///
    /// Arguments and errors are as for [`read_only`](Self::read_only).
    pub fn read_write<F>(
        &mut self,
        path: &str,
        method: &str,
        auth: Auth,
        handler: F,
    ) -> BridgeResult<()>
    where
        F: for<'a> Fn(&mut WriteContext<'a>) -> EndpointResult + RetrySafeHandler + 'static,
    {
        self.register(path, method, auth, Handler::Write(Box::new(handler)))
    }

    fn register(
        &mut self,
        path: &str,
        method: &str,
        auth: Auth,
        handler: Handler,
    ) -> BridgeResult<()> {
        let read_only = matches!(handler, Handler::Read(_)) as i32;
        let user_data = Box::into_raw(Box::new(handler)).cast::<c_void>();
        // SAFETY: All inputs are valid for this call. Ownership of user_data is
        // transferred only when registration succeeds.
        let result = unsafe {
            ffi::ccf_rust_register_endpoint(
                self.raw.as_ptr(),
                raw_str(path),
                raw_str(method),
                auth.raw(),
                read_only,
                invoke_handler,
                drop_handler,
                user_data,
            )
        };
        if let Err(error) = decode_result(result) {
            // SAFETY: Registration failed, so C++ did not retain user_data.
            unsafe { drop_handler(user_data) };
            return Err(error);
        }
        Ok(())
    }
}

/// Implements the `ccf_rust_app_register` function exported by `export_app!`.
///
/// # Safety
///
/// `raw_registry` must be the registry passed by CCF to
/// `ccf_rust_app_register`.
#[doc(hidden)]
pub unsafe fn register_app<F>(raw_registry: *mut RawRegistry, register: F) -> i32
where
    F: FnOnce(&mut Registry) -> BridgeResult<()>,
{
    install_panic_hook();
    let result = catch_app_panic(|| {
        // SAFETY: The caller passes the live registry for this call.
        let mut registry = unsafe { Registry::from_raw(raw_registry) }?;
        register(&mut registry)
    });
    match result {
        Ok(Ok(())) => RawResult::Ok as i32,
        _ => RawResult::InternalError as i32,
    }
}

/// Export `register`, a `fn(&mut Registry) -> BridgeResult<()>`, as the
/// application's entry point.
///
/// Invoke once in the application crate, as `ccf_app::export_app!(register);`.
/// If `register` returns an error or panics, CCF fails to initialize the
/// application. The macro also keeps panic messages from application code,
/// which may contain confidential data, out of node output.
#[macro_export]
macro_rules! export_app {
    ($register:path) => {
        #[doc(hidden)]
        #[unsafe(no_mangle)]
        pub extern "C" fn ccf_rust_app_abi_version() -> u32 {
            $crate::ABI_VERSION
        }

        #[doc(hidden)]
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn ccf_rust_app_register(
            raw_registry: *mut $crate::RawRegistry,
        ) -> i32 {
            // SAFETY: The C++ bridge passes a live registry for this call.
            unsafe { $crate::register_app(raw_registry, $register) }
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_raw_result_codes() {
        assert_eq!(decode_result(0), Ok(()));
        assert_eq!(decode_result(1), Err(BridgeError::NotFound));
        assert_eq!(decode_result(2), Err(BridgeError::InvalidArgument));
        assert_eq!(decode_result(3), Err(BridgeError::ReadOnly));
        assert_eq!(decode_result(4), Err(BridgeError::Internal));
        assert_eq!(decode_result(5), Err(BridgeError::AccessDenied));
        assert_eq!(decode_result(-1), Err(BridgeError::Internal));
        assert_eq!(decode_result(99), Err(BridgeError::Internal));
    }

    #[test]
    fn access_denied_remains_an_http_500_bridge_error() {
        let error = EndpointError::from(BridgeError::AccessDenied);
        assert_eq!(error.status, 500);
        assert_eq!(error.code, "InternalError");
        assert_eq!(error.message, "CCF bridge error: AccessDenied");
    }

    #[test]
    fn rejects_null_registry() {
        // SAFETY: This intentionally exercises null validation.
        assert!(matches!(
            unsafe { Registry::from_raw(std::ptr::null_mut()) },
            Err(BridgeError::InvalidArgument)
        ));
    }

    #[test]
    fn preserves_error_status_for_bridge_validation() {
        assert_eq!(EndpointError::new(432, "Error", "message").status, 432);
    }

    #[test]
    fn panicking_handler_returns_internal_error() {
        let handler = Box::new(Handler::Write(Box::new(|_| panic!("test panic"))));
        let user_data = Box::into_raw(handler).cast::<c_void>();
        let raw_context = NonNull::<RawEndpointContext>::dangling().as_ptr();
        // SAFETY: In the test-only FFI stubs, the context pointer is never
        // dereferenced. This exercises the panic trampoline without invoking
        // any real C++ bridge logic.
        let result = unsafe { invoke_handler(user_data, raw_context) };
        assert_eq!(result, RawResult::InternalError as i32);
        // SAFETY: The test retains ownership of the handler.
        unsafe { drop_handler(user_data) };
    }

    #[test]
    fn restores_app_callback_marker() {
        assert!(!in_app_callback());
        let nested = catch_app_panic(|| {
            assert!(catch_app_panic(|| ()).is_ok());
            in_app_callback()
        });
        assert_eq!(nested.ok(), Some(true));
        assert!(catch_app_panic::<()>(|| panic!("test panic")).is_err());
        assert!(!in_app_callback());
    }

    #[test]
    fn panic_hook_forwards_only_panics_outside_app_callbacks() {
        thread_local! {
            static REPORTS: Cell<usize> = const { Cell::new(0) };
        }
        let default_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            REPORTS.set(REPORTS.get() + 1);
            default_hook(info);
        }));
        install_panic_hook();

        assert!(catch_app_panic::<()>(|| panic!("test panic")).is_err());
        assert_eq!(REPORTS.get(), 0);
        assert!(catch_unwind(|| panic!("test panic")).is_err());
        assert_eq!(REPORTS.get(), 1);
    }
}
