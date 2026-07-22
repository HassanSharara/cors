//! Integration shape for `water_http`, whose response side exposes
//! `sender.set_header(key: &[u8], value: &[u8])`. Adjust the request-side
//! header lookups (`context.header(...)` below) to match whatever
//! `water_http`'s `HttpContext` actually calls its accessor — the
//! `cors-core` calls themselves don't change.

use cors_core::{AllowHeaders, AllowOrigin, Cors, CorsDecision};
use std::time::Duration;

fn build_cors() -> Cors {
    Cors::builder()
        .allow_origin(AllowOrigin::suffix([".example.com"]))
        // .allow_methods(["GET", "POST", "PUT", "PATCH", "DELETE"])
        .allow_methods_str("GET, POST, PUT, DELETE")
        .allow_headers(AllowHeaders::list(["content-type", "authorization"]))
        .allow_headers(AllowHeaders::from_str("Content-Type, Authorization"))
        .expose_headers(["x-request-id"])
        .allow_credentials(true)
        .max_age(Duration::from_secs(3600))
        .allow_private_network(true)
        .build()
        .expect("valid cors configuration")
}

/// Pseudocode against water_http's `functions_builder!` handler shape —
/// swap `context.header(...)` for the real accessor name and this drops
/// straight into a controller function.
///
/// ```ignore
/// water_http::functions_builder! {
///     pub async fn any_route(context) {
///         let cors = CORS.get_or_init(build_cors); // build once, reuse
///         let mut sender = context.sender();
///
///         let decision = CORS_INSTANCE.evaluate(
///             context.method(),
///             context.header(b"origin"),
///             context.header(b"access-control-request-method"),
///             context.header(b"access-control-request-headers"),
///             context.header(b"access-control-request-private-network") == Some(b"true"),
///         );
///
///         match decision {
///             CorsDecision::NotCors => {
///                 // no Origin header — handle the request normally
///             }
///             CorsDecision::Rejected => {
///                 // Origin present but not allowed (or looked malicious) —
///                 // send no CORS headers, still handle or 403 as you prefer
///             }
///             CorsDecision::Simple(headers) => {
///                 for (key, value) in headers.iter() {
///                     sender.set_header(key.as_ref(), value.as_ref());
///                 }
///                 // ...then run your normal handler logic and
///                 // sender.send_str(...) / send_json(...) as usual
///             }
///             CorsDecision::Preflight(headers) => {
///                 for (key, value) in headers.iter() {
///                     sender.set_header(key.as_ref(), value.as_ref());
///                 }
///                 sender.set_status(204);
///                 sender.send_str("").await.ok();
///                 return; // short-circuit: never reach your route logic
///             }
///         }
///     }
/// }
/// ```
fn main() {
    let cors = build_cors();

    cors.static_headers(|key,value| println!(
        "sender.set_header({:?}, {:?})",
        key,
        String::from_utf8_lossy(value)
    ));
    println!("static headers end");
    
    // Simulated preflight, just to show evaluate()'s output shape.
    let decision = cors.evaluate(
        b"OPTIONS",
        Some(b"https://app.example.com"),
        Some(b"PUT"),
        Some(b"content-type"),
        false,
    );



    if let CorsDecision::Preflight(headers) = decision {
        for (key, value) in headers.iter() {
            println!(
                "sender.set_header({:?}, {:?})",
                String::from_utf8_lossy(key),
                String::from_utf8_lossy(value)
            );
        }
    }
}

