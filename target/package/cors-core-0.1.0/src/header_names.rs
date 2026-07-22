//! Static header name byte strings.
//!
//! Names are lowercase on purpose: HTTP/2 and HTTP/3 *require* lowercase
//! header names on the wire, and HTTP/1.1 is case-insensitive, so lowercase
//! is the one representation that is always correct. `Bytes::from_static`
//! means these never allocate and are cheap (refcount bump) to clone.

use bytes::Bytes;

pub const ORIGIN: &[u8] = b"origin";
pub const ACCESS_CONTROL_REQUEST_METHOD: &[u8] = b"access-control-request-method";
pub const ACCESS_CONTROL_REQUEST_HEADERS: &[u8] = b"access-control-request-headers";
pub const ACCESS_CONTROL_REQUEST_PRIVATE_NETWORK: &[u8] =
    b"access-control-request-private-network";

pub fn allow_origin() -> Bytes {
    Bytes::from_static(b"access-control-allow-origin")
}
pub fn allow_methods() -> Bytes {
    Bytes::from_static(b"access-control-allow-methods")
}
pub fn allow_headers() -> Bytes {
    Bytes::from_static(b"access-control-allow-headers")
}
pub fn allow_credentials() -> Bytes {
    Bytes::from_static(b"access-control-allow-credentials")
}
pub fn expose_headers() -> Bytes {
    Bytes::from_static(b"access-control-expose-headers")
}
pub fn max_age() -> Bytes {
    Bytes::from_static(b"access-control-max-age")
}
pub fn allow_private_network() -> Bytes {
    Bytes::from_static(b"access-control-allow-private-network")
}
pub fn vary() -> Bytes {
    Bytes::from_static(b"vary")
}

pub const TRUE: &[u8] = b"true";
pub const WILDCARD: &[u8] = b"*";
pub const VARY_ORIGIN: &[u8] = b"origin";
pub const VARY_ORIGIN_ACRM_ACRH: &[u8] =
    b"origin, access-control-request-method, access-control-request-headers";
