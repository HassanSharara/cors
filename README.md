# cors-core

A zero-copy, allocation-minimal CORS decision engine with **no HTTP framework
dependency**. You feed it raw byte slices from the request; it hands back a
list of `(Bytes, Bytes)` header pairs for you to write onto the response
with whatever framework you're using — `water_http`, raw `hyper`, a custom
server, anything that speaks bytes.

## Why

Most CORS crates are tied to one framework (`tower-http`, `actix-cors`,
`warp::cors`, ...) and internally allocate `String`/`HeaderMap` on every
request. This crate:

- Has **zero framework dependencies** — only `bytes`, `smallvec`, `ahash`.
- Precomputes everything that doesn't vary per request (allowed methods,
  explicit allowed-headers list, `Max-Age`, exposed headers) **once**, at
  build time.
- On the hot path, only clones existing `Bytes` handles (atomic refcount
  bump) except for echoing `Origin` back, which is a single
  `copy_from_slice`.
- Returns headers in a `SmallVec<[(Bytes, Bytes); 8]>` — stack-allocated for
  the overwhelming majority of responses, no heap traffic at all.

## Covers the full CORS surface

- `Access-Control-Allow-Origin` — wildcard, exact allow-list (hashed O(1)
  lookup), suffix wildcards (`.example.com`), or an arbitrary predicate
  (regex, DB-backed, whatever).
- `Access-Control-Allow-Credentials`, with automatic downgrade of `Any`
  origins/headers to reflection (browsers reject literal `*` alongside
  credentials).
- `Access-Control-Allow-Methods` / `Access-Control-Allow-Headers`
  (explicit list, mirror the request, or wildcard).
- `Access-Control-Expose-Headers` on actual responses.
- `Access-Control-Max-Age` for preflight caching.
- `Vary` set correctly (`Origin` alone on simple responses; `Origin,
  Access-Control-Request-Method, Access-Control-Request-Headers` on
  preflight) whenever the allowed origin isn't a static wildcard.
- Private Network Access (`Access-Control-Request/Allow-Private-Network`,
  Chrome's extension for requests to local/private IPs).
- Correct preflight detection (`OPTIONS` + presence of
  `Access-Control-Request-Method`, not just the method alone).
- **Header-injection guard**: `Origin` and mirrored
  `Access-Control-Request-Headers` values are the only client-controlled
  bytes this crate ever echoes back into a response header. Both are
  checked for `\r`, `\n`, and NUL before use — a client can't smuggle
  extra headers (response splitting) by putting CRLF sequences in
  `Origin`. A bad `Origin` gets `CorsDecision::Rejected`; a bad mirrored
  header value is silently dropped rather than reflected.

## Quick start

```rust
use cors_core::{Cors, AllowOrigin, AllowHeaders};
use std::time::Duration;


let cors = Cors::builder()
    .allow_origin(AllowOrigin::exact(["https://example.com"]))
    .allow_methods(["GET", "POST", "PUT", "DELETE"])
    .allow_headers(AllowHeaders::list(["content-type", "authorization"]))
    .allow_credentials(true)
    .max_age(Duration::from_secs(3600))
    .build()
    .unwrap();


cors.static_headers(|key,value| println!(
  "sender.set_header({:?}, {:?})",
  key,
  String::from_utf8_lossy(value)
));

// Skips the per-build join+allocation entirely — stored as a
// pointer+length for the life of the policy.
// .allow_methods_str("GET, POST, PUT, DELETE")

let decision = cors.evaluate(
    b"GET",                          // method
    Some(b"https://example.com"),    // Origin header
    None,                            // Access-Control-Request-Method (preflight only)
    None,                            // Access-Control-Request-Headers (preflight only)
    false,                           // Access-Control-Request-Private-Network present?
);
```

`evaluate` returns a `CorsDecision`:

- `NotCors` — no `Origin` header; forward the request untouched.
- `Rejected` — `Origin` present but not allowed; emit no CORS headers.
- `Simple(headers)` — allowed, ordinary request; attach headers, forward to
  your handler.
- `Preflight(headers)` — allowed preflight; short-circuit with `204` and
  these headers, don't forward to your handler.

See `examples/generic_integration.rs` for the full request → decision →
response wiring shape.

## Header name casing

Header names are emitted **lowercase** (`access-control-allow-origin`, not
`Access-Control-Allow-Origin`). This is required on the wire for HTTP/2 and
HTTP/3, and HTTP/1.1 is case-insensitive, so lowercase is the one
representation that's always valid.

## A note on this build

This crate was written without a local Rust toolchain available to compile
or `cargo test` it before handing it to you — please run:

```sh
cargo build
cargo test
```

as a first step. The logic and API surface are complete and consistent, but
give it a real compile pass before relying on it, especially around the
`ahash`/`smallvec` trait bounds and the doctest in `lib.rs`.

## License

MIT OR Apache-2.0
