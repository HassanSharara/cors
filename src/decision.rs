use bytes::Bytes;
use smallvec::SmallVec;

/// A single response header as raw bytes, ready to hand to any HTTP
/// framework that accepts `(key, value)` byte pairs.
pub type HeaderPair = (Bytes, Bytes);

/// Most CORS responses need 6 headers or fewer, so this stays entirely on
/// the stack in the common case — no heap allocation at all.
pub type HeaderList = SmallVec<[HeaderPair; 8]>;

/// The outcome of evaluating a request against a [`crate::Cors`]
/// configuration.
#[derive(Debug)]
pub enum CorsDecision {
    /// No `Origin` header was present — this isn't a CORS request at all.
    /// Forward it to your handler untouched.
    NotCors,
    /// The `Origin` was present but not allowed. Emit no CORS headers
    /// (the browser will block the response client-side). Most
    /// integrations should still let the request reach the handler for a
    /// same-origin-safe response, or return 403 — that policy choice is
    /// left to you.
    Rejected,
    /// A regular (simple/actual) cross-origin request that is allowed.
    /// Attach these headers to the real response and forward the request
    /// to your handler as usual.
    Simple(HeaderList),
    /// A CORS preflight (`OPTIONS` with `Access-Control-Request-Method`)
    /// that is allowed. Short-circuit: respond immediately with these
    /// headers and an empty `204 No Content` body — do not forward to
    /// your handler.
    Preflight(HeaderList),
}

impl CorsDecision {
    pub fn headers(&self) -> Option<&HeaderList> {
        match self {
            CorsDecision::Simple(h) | CorsDecision::Preflight(h) => Some(h),
            _ => None,
        }
    }

    pub fn is_preflight(&self) -> bool {
        matches!(self, CorsDecision::Preflight(_))
    }
}
