//! `cors-core`: a zero-copy, allocation-minimal CORS decision engine.
//!
//! This crate has **no HTTP framework dependency**. You give it raw byte
//! slices pulled from the request (`Origin`, `Access-Control-Request-Method`,
//! `Access-Control-Request-Headers`, the method), and it gives you back a
//! list of `(Bytes, Bytes)` header pairs to write onto the response with
//! whatever framework you're using (`water_http`, raw `hyper`, a custom
//! server, anything).
//!
//! ```
//! use cors_core::{Cors, AllowOrigin, AllowHeaders};
//! use std::time::Duration;
//!
//! let cors = Cors::builder()
//!     .allow_origin(AllowOrigin::exact(["https://example.com"]))
//!     .allow_methods(["GET", "POST", "PUT", "DELETE"])
//!     .allow_headers(AllowHeaders::list(["content-type", "authorization"]))
//!     .allow_credentials(true)
//!     .max_age(Duration::from_secs(3600))
//!     .build()
//!     .unwrap();
//!
//! // Actual request:
//! let decision = cors.evaluate(
//!     b"GET",
//!     Some(b"https://example.com"),
//!     None,
//!     None,
//!     false,
//! );
//!
//! // Preflight:
//! let preflight = cors.evaluate(
//!     b"OPTIONS",
//!     Some(b"https://example.com"),
//!     Some(b"PUT"),
//!     Some(b"content-type"),
//!     false,
//! );
//! assert!(preflight.is_preflight());
//! ```
//!
//! ## Design
//! - Everything that doesn't depend on the incoming request (the allowed
//!   methods list, an explicit allowed-headers list, `Max-Age`, exposed
//!   headers) is computed **once**, at [`CorsBuilder::build`] time, into
//!   `Bytes` buffers.
//! - Evaluating a request ([`Cors::evaluate`]) does at most one byte copy
//!   (echoing `Origin` back) and otherwise only clones existing `Bytes`
//!   handles — an atomic refcount bump, not a deep copy.
//! - The returned header list is a [`smallvec::SmallVec`] that stays on the
//!   stack for the (overwhelmingly common) case of 8 or fewer headers — no
//!   heap allocation on the hot path at all.
//! - Origin matching supports exact sets (hashed, O(1) average), suffix
//!   wildcards (`.example.com`), and arbitrary predicates for anything more
//!   exotic (regex, DB-backed allow lists, etc).

mod allow_headers;
mod builder;
mod cors;
mod decision;
mod header_names;
mod origin;

pub use allow_headers::AllowHeaders;
pub use header_names::*;
pub use builder::{CorsBuildError, CorsBuilder};
pub use cors::Cors;
pub use decision::{CorsDecision, HeaderList, HeaderPair};
pub use origin::{AllowOrigin, OriginMatch};
