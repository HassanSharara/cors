use bytes::Bytes;
use smallvec::SmallVec;

use crate::allow_headers::AllowHeaders;
use crate::decision::{CorsDecision, HeaderList};
use crate::header_names;
use crate::origin::{AllowOrigin, OriginMatch};

/// Client-controlled bytes (`Origin`, `Access-Control-Request-Headers`) get
/// copied verbatim into response headers when we echo/mirror them. Without
/// this check, a client could send e.g. `Origin: https://evil.test\r\nSet-Cookie: x=1`
/// and have that injected straight into the response — HTTP response
/// splitting / header injection. Any header value we did not construct
/// ourselves is validated here before it's allowed anywhere near the
/// output.
#[inline]
fn is_safe_header_value(bytes: &[u8]) -> bool {
    !bytes.iter().any(|&b| b == b'\r' || b == b'\n' || b == 0)
}

/// A header value known at build time.
///
/// Split into two variants so the common case — a `&'static` string baked
/// in by the operator (`"GET, POST, PUT"`, `"3600"`, etc.) — costs nothing
/// to store and nothing to clone: no allocation, no atomic refcount, just a
/// pointer + length copy. Values built at runtime (loaded from config,
/// joined from a `Vec<String>`, ...) fall back to `Bytes`, which is still
/// cheap to clone (one atomic increment) but isn't free.
#[derive(Clone)]
pub enum HeaderValue {
    Static(&'static [u8]),
    Shared(Bytes),
}

impl HeaderValue {
    #[inline]
    fn as_bytes(&self) -> &[u8] {
        match self {
            HeaderValue::Static(b) => b,
            HeaderValue::Shared(b) => b,
        }
    }

    /// Turn this into an owned `Bytes` for insertion into a response
    /// header list. `Static` goes through `Bytes::from_static`, which is
    /// just as cheap as cloning it would be (no heap touch either way).
    #[inline]
    fn to_bytes(&self) -> Bytes {
        match self {
            HeaderValue::Static(b) => Bytes::from_static(b),
            HeaderValue::Shared(b) => b.clone(),
        }
    }
}

/// Anything that can become a build-time [`HeaderValue`] without an
/// unnecessary copy.
///
/// - `&'static str` / `&'static [u8]` are stored as-is: no allocation, no
///   refcount, ever.
/// - Owned `String` / `Vec<u8>` are moved into a `Bytes` via `From`, reusing
///   the existing allocation.
/// - `Bytes` is passed through unchanged, useful if the caller already
///   built or cached one.
pub trait IntoHeaderBytes {
    fn into_header_bytes(self) -> HeaderValue;
}

impl IntoHeaderBytes for &'static str {
    #[inline]
    fn into_header_bytes(self) -> HeaderValue {
        HeaderValue::Static(self.as_bytes())
    }
}

impl IntoHeaderBytes for &'static [u8] {
    #[inline]
    fn into_header_bytes(self) -> HeaderValue {
        HeaderValue::Static(self)
    }
}

impl IntoHeaderBytes for String {
    #[inline]
    fn into_header_bytes(self) -> HeaderValue {
        HeaderValue::Shared(Bytes::from(self))
    }
}

impl IntoHeaderBytes for Vec<u8> {
    #[inline]
    fn into_header_bytes(self) -> HeaderValue {
        HeaderValue::Shared(Bytes::from(self))
    }
}

impl IntoHeaderBytes for Bytes {
    #[inline]
    fn into_header_bytes(self) -> HeaderValue {
        HeaderValue::Shared(self)
    }
}

/// Validate a build-time header value, rejecting CR/LF/NUL. This runs once
/// per policy build, not per request — it exists to catch operator/config
/// typos, not attacker input (the actual attacker-controlled values,
/// `Origin` and `Access-Control-Request-Headers`, are validated per-request
/// in [`Cors::evaluate`]).
pub(crate) fn validate_header_value(
    value: impl IntoHeaderBytes,
    field: &'static str,
) -> Result<HeaderValue, crate::builder::CorsBuildError> {
    let value = value.into_header_bytes();
    if is_safe_header_value(value.as_bytes()) {
        Ok(value)
    } else {
        Err(crate::builder::CorsBuildError::InvalidHeaderValue(field))
    }
}

/// A fully-built, immutable CORS policy. Cheap to clone (an `Arc`-backed
/// wrapper is recommended if you share it across threads — everything
/// inside is already `Send + Sync`).
///
/// All the parts of a response that don't depend on the incoming request
/// (allowed methods, an explicit allowed-headers list, max-age, exposed
/// headers) are computed exactly once, at [`build`](crate::CorsBuilder::build)
/// time, into [`HeaderValue`]s. Evaluating a request therefore does at most
/// one `Bytes::copy_from_slice` (to echo the `Origin` back) and otherwise
/// only materializes existing static/shared values — no allocation on the
/// hot path beyond what's strictly new per request.
pub struct Cors {
    pub(crate) allow_origin: AllowOrigin,
    pub(crate) allow_credentials: bool,
    pub(crate) allow_methods: HeaderValue,
    pub(crate) allow_headers: AllowHeaders,
    pub(crate) expose_headers: Option<HeaderValue>,
    pub(crate) max_age: Option<HeaderValue>,
    pub(crate) allow_private_network: bool,
}

impl Cors {
    pub fn builder() -> crate::builder::CorsBuilder {
        crate::builder::CorsBuilder::new()
    }

    /// Evaluate a single request and decide what (if any) CORS headers to
    /// send back.
    ///
    /// Callers are responsible for pulling the relevant raw header values
    /// out of whatever request type their framework uses — this crate has
    /// no HTTP-framework dependency at all.
    ///
    /// # Arguments
    /// * `method` — the request's HTTP method, e.g. `b"GET"` or `b"OPTIONS"`.
    /// * `origin` — the raw value of the `Origin` header, if present.
    /// * `request_method` — the raw value of `Access-Control-Request-Method`,
    ///   present only on preflight requests.
    /// * `request_headers` — the raw value of `Access-Control-Request-Headers`,
    ///   present only on preflight requests that ask for non-simple headers.
    /// * `request_private_network` — whether
    ///   `Access-Control-Request-Private-Network: true` was sent (Chrome's
    ///   Private Network Access extension).
    #[inline]
    pub fn evaluate(
        &self,
        method: &[u8],
        origin: Option<&[u8]>,
        request_method: Option<&[u8]>,
        request_headers: Option<&[u8]>,
        request_private_network: bool,
    ) -> CorsDecision {
        let origin = match origin {
            Some(o) if !o.is_empty() && is_safe_header_value(o) => o,
            Some(_) => return CorsDecision::Rejected,
            None => return CorsDecision::NotCors,
        };

        let is_preflight = request_method.is_some() && method.eq_ignore_ascii_case(b"OPTIONS");

        let origin_match = self.allow_origin.evaluate(origin, self.allow_credentials);
        if origin_match == OriginMatch::Denied {
            return CorsDecision::Rejected;
        }

        let mut headers: HeaderList = SmallVec::new();

        match origin_match {
            OriginMatch::Wildcard => {
                headers.push((
                    header_names::allow_origin(),
                    Bytes::from_static(header_names::WILDCARD),
                ));
            }
            OriginMatch::Echo => {
                headers.push((header_names::allow_origin(), Bytes::copy_from_slice(origin)));
                let vary_value = if is_preflight {
                    header_names::VARY_ORIGIN_ACRM_ACRH
                } else {
                    header_names::VARY_ORIGIN
                };
                headers.push((header_names::vary(), Bytes::from_static(vary_value)));
            }
            OriginMatch::Denied => unreachable!("handled above"),
        }

        if self.allow_credentials {
            headers.push((
                header_names::allow_credentials(),
                Bytes::from_static(header_names::TRUE),
            ));
        }

        if is_preflight {
            headers.push((header_names::allow_methods(), self.allow_methods.to_bytes()));

            match &self.allow_headers {
                AllowHeaders::Any if !self.allow_credentials => {
                    headers.push((
                        header_names::allow_headers(),
                        Bytes::from_static(header_names::WILDCARD),
                    ));
                }
                AllowHeaders::Any | AllowHeaders::Mirror => {
                    if let Some(rh) = request_headers {
                        if !rh.is_empty() && is_safe_header_value(rh) {
                            headers.push((
                                header_names::allow_headers(),
                                Bytes::copy_from_slice(rh),
                            ));
                        }
                    }
                }
                AllowHeaders::List(list) => {
                    headers.push((header_names::allow_headers(), list.clone()));
                }
            }

            if let Some(ma) = &self.max_age {
                headers.push((header_names::max_age(), ma.to_bytes()));
            }

            if self.allow_private_network && request_private_network {
                headers.push((
                    header_names::allow_private_network(),
                    Bytes::from_static(header_names::TRUE),
                ));
            }

            CorsDecision::Preflight(headers)
        } else {
            if let Some(eh) = &self.expose_headers {
                headers.push((header_names::expose_headers(), eh.to_bytes()));
            }
            CorsDecision::Simple(headers)
        }
    }


    /// The static (non-request-dependent) headers this policy would send,
    /// independent of any particular request. Skips `evaluate()` entirely
    /// and allocates nothing — `callback` is invoked once per header with
    /// `(name, value)` as raw bytes; do your own parsing/insertion inside
    /// it.
    ///
    /// Excludes anything that only exists because of a specific request:
    /// - `Access-Control-Allow-Origin` (depends on the incoming `Origin`,
    ///   or is a fixed wildcard — see [`static_allow_origin`] for the
    ///   wildcard case)
    /// - `Vary`
    /// - `Access-Control-Allow-Headers` when the policy is `Mirror` or
    ///   `Any` (both depend on `Access-Control-Request-Headers`)
    /// - `Access-Control-Allow-Private-Network` (depends on the request
    ///   flag)
    ///
    /// [`static_allow_origin`]: Self::static_allow_origin
    pub fn static_headers<F>(&self, mut callback: F)
    where
        F: FnMut(&str, &[u8]),
    {
        fn name_str(b: &Bytes) -> &str {
            std::str::from_utf8(b).unwrap_or("")
        }

        if self.allow_credentials {
            let name = header_names::allow_credentials();
            callback(name_str(&name), header_names::TRUE);
        }

        let name = header_names::allow_methods();
        callback(name_str(&name), self.allow_methods.as_bytes());

        if let AllowHeaders::List(list) = &self.allow_headers {
            let name = header_names::allow_headers();
            callback(name_str(&name), &**list);
        }

        if let Some(ma) = &self.max_age {
            let name = header_names::max_age();
            callback(name_str(&name), ma.as_bytes());
        }

        if let Some(eh) = &self.expose_headers {
            let name = header_names::expose_headers();
            callback(name_str(&name), eh.as_bytes());
        }
    }

}