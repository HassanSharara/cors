use std::fmt;
use std::time::Duration;

// use bytes::Bytes;

use crate::allow_headers::AllowHeaders;
use crate::cors::{validate_header_value, Cors, HeaderValue};
use crate::origin::AllowOrigin;

/// Errors that can occur while finishing a [`CorsBuilder`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CorsBuildError {
    /// No origin policy was configured. Call `.allow_origin(...)`.
    MissingAllowOrigin,
    /// No allowed methods were configured. Call `.allow_methods(...)`.
    MissingAllowMethods,
    /// `allow_credentials(true)` was set together with a wildcard
    /// `allow_headers(AllowHeaders::Any)` *and* an explicit refusal to
    /// mirror — this combination can never produce a spec-valid response.
    /// (In practice this crate auto-downgrades `Any` to mirroring when
    /// credentials are on, so this only fires if you construct
    /// `AllowHeaders::List` containing the literal `"*"` together with
    /// credentials, which browsers will reject.)
    WildcardHeadersWithCredentials,
    /// A header value supplied to the builder contained a raw `\r`, `\n`,
    /// or NUL byte, which would allow HTTP response-splitting if sent
    /// as-is. The `&'static str` field name identifies which setter it
    /// came from.
    InvalidHeaderValue(&'static str),
}

impl fmt::Display for CorsBuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CorsBuildError::MissingAllowOrigin => {
                write!(f, "CorsBuilder: allow_origin(...) was never set")
            }
            CorsBuildError::MissingAllowMethods => {
                write!(f, "CorsBuilder: allow_methods(...) was never set")
            }
            CorsBuildError::WildcardHeadersWithCredentials => write!(
                f,
                "CorsBuilder: an explicit '*' in allow_headers is invalid together with allow_credentials(true)"
            ),
            CorsBuildError::InvalidHeaderValue(field) => write!(
                f,
                "CorsBuilder: {field}(...) contained a CR, LF, or NUL byte"
            ),
        }
    }
}

impl std::error::Error for CorsBuildError {}

/// Builder for a [`Cors`] policy. Every option that doesn't vary per
/// request is resolved into a precomputed [`HeaderValue`] in [`build`] —
/// `&'static` inputs stay allocation-free for the lifetime of the policy;
/// owned/runtime-built inputs are stored as a refcounted `Bytes`.
pub struct CorsBuilder {
    allow_origin: Option<AllowOrigin>,
    allow_credentials: bool,
    allow_methods: Option<Vec<u8>>,
    allow_headers: AllowHeaders,
    expose_headers: Option<Vec<u8>>,
    max_age: Option<Duration>,
    allow_private_network: bool,
}

impl CorsBuilder {
    pub fn new() -> Self {
        Self {
            allow_origin: None,
            allow_credentials: false,
            allow_methods: None,
            allow_headers: AllowHeaders::Mirror,
            expose_headers: None,
            max_age: None,
            allow_private_network: false,
        }
    }

    /// Set which origins are allowed. See [`AllowOrigin`] for the
    /// available strategies (exact list, suffix wildcards, predicate, or
    /// "any").
    pub fn allow_origin(mut self, policy: AllowOrigin) -> Self {
        self.allow_origin = Some(policy);
        self
    }

    /// Whether to send `Access-Control-Allow-Credentials: true`. When on,
    /// `AllowOrigin::Any` and `AllowHeaders::Any` automatically switch from
    /// the literal wildcard to reflecting the request, since browsers
    /// reject a literal `*` alongside credentials.
    pub fn allow_credentials(mut self, yes: bool) -> Self {
        self.allow_credentials = yes;
        self
    }

    /// Methods allowed for cross-origin requests, e.g.
    /// `["GET", "POST", "PUT", "DELETE"]`. Joined into a single
    /// comma-separated buffer once, at build time.
    ///
    /// If you already have a single pre-joined string (the common case —
    /// `.allow_methods(["GET", "POST"])` vs. a static
    /// `.allow_methods_str("GET, POST")`), prefer
    /// [`allow_methods_str`](Self::allow_methods_str): a `&'static str`
    /// there skips the join buffer entirely and costs nothing to store.
    pub fn allow_methods<I, S>(mut self, methods: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<[u8]>,
    {
        let mut buf = Vec::new();
        for (i, m) in methods.into_iter().enumerate() {
            if i > 0 {
                buf.push(b',');
            }
            buf.extend_from_slice(m.as_ref());
        }
        self.allow_methods = Some(buf);
        self
    }

    /// Same as [`allow_methods`](Self::allow_methods) but takes an
    /// already-joined value directly — pass a `&'static str` (e.g.
    /// `"GET, POST, PUT, DELETE"`) to avoid the per-build allocation
    /// entirely.
    pub fn allow_methods_str(mut self, methods: impl crate::cors::IntoHeaderBytes) -> Self {
        self.allow_methods = Some(match methods.into_header_bytes() {
            HeaderValue::Static(b) => b.to_vec(),
            HeaderValue::Shared(b) => b.to_vec(),
        });
        self
    }

    /// Which request headers are allowed on preflight. Defaults to
    /// [`AllowHeaders::Mirror`] (echo back whatever the browser asked for)
    /// if never called.
    pub fn allow_headers(mut self, policy: AllowHeaders) -> Self {
        self.allow_headers = policy;
        self
    }

    /// Headers exposed to client-side JS via `Access-Control-Expose-Headers`
    /// on actual (non-preflight) responses. Anything not listed here (or
    /// outside the CORS-safelisted set) is invisible to `fetch`/`XHR` even
    /// though it's present on the wire.
    pub fn expose_headers<I, S>(mut self, headers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<[u8]>,
    {
        let mut buf = Vec::new();
        for (i, h) in headers.into_iter().enumerate() {
            if i > 0 {
                buf.push(b',');
            }
            buf.extend_from_slice(h.as_ref());
        }
        self.expose_headers = Some(buf);
        self
    }

    /// How long browsers may cache a preflight response, sent as
    /// `Access-Control-Max-Age` in whole seconds.
    pub fn max_age(mut self, duration: Duration) -> Self {
        self.max_age = Some(duration);
        self
    }

    /// Enable Chrome's Private Network Access preflight extension: reply
    /// with `Access-Control-Allow-Private-Network: true` whenever the
    /// request sends `Access-Control-Request-Private-Network: true`.
    pub fn allow_private_network(mut self, yes: bool) -> Self {
        self.allow_private_network = yes;
        self
    }

    pub fn build(self) -> Result<Cors, CorsBuildError> {
        let allow_origin = self.allow_origin.ok_or(CorsBuildError::MissingAllowOrigin)?;
        let allow_methods = self
            .allow_methods
            .ok_or(CorsBuildError::MissingAllowMethods)?;

        if let AllowHeaders::List(list) = &self.allow_headers {
            if self.allow_credentials && **list == *b"*" {
                return Err(CorsBuildError::WildcardHeadersWithCredentials);
            }
        }

        let allow_methods = validate_header_value(allow_methods, "allow_methods")?;

        let expose_headers = self
            .expose_headers
            .map(|eh| validate_header_value(eh, "expose_headers"))
            .transpose()?;

        let max_age = self
            .max_age
            .map(|d| validate_header_value(d.as_secs().to_string(), "max_age"))
            .transpose()?;

        Ok(Cors {
            allow_origin,
            allow_credentials: self.allow_credentials,
            allow_methods,
            allow_headers: self.allow_headers,
            expose_headers,
            max_age,
            allow_private_network: self.allow_private_network,
        })
    }
}

impl Default for CorsBuilder {
    fn default() -> Self {
        Self::new()
    }
}