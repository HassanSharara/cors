use cors_core::{AllowHeaders, AllowOrigin, Cors, CorsDecision};
use std::time::Duration;

fn find<'a>(headers: &'a cors_core::HeaderList, name: &[u8]) -> Option<&'a [u8]> {
    headers
        .iter()
        .find(|(k, _)| k.as_ref() == name)
        .map(|(_, v)| v.as_ref())
}

#[test]
fn not_cors_without_origin() {
    let cors = Cors::builder()
        .allow_origin(AllowOrigin::Any)
        .allow_methods(["GET"])
        .build()
        .unwrap();

    let decision = cors.evaluate(b"GET", None, None, None, false);
    assert!(matches!(decision, CorsDecision::NotCors));
}

#[test]
fn wildcard_origin_no_credentials() {
    let cors = Cors::builder()
        .allow_origin(AllowOrigin::Any)
        .allow_methods(["GET"])
        .build()
        .unwrap();

    let decision = cors.evaluate(b"GET", Some(b"https://anywhere.test"), None, None, false);
    let headers = decision.headers().unwrap();
    assert_eq!(find(headers, b"access-control-allow-origin"), Some(b"*".as_ref()));
    assert!(find(headers, b"vary").is_none());
}

#[test]
fn any_origin_downgrades_to_echo_with_credentials() {
    let cors = Cors::builder()
        .allow_origin(AllowOrigin::Any)
        .allow_credentials(true)
        .allow_methods(["GET"])
        .build()
        .unwrap();

    let decision = cors.evaluate(b"GET", Some(b"https://anywhere.test"), None, None, false);
    let headers = decision.headers().unwrap();
    assert_eq!(
        find(headers, b"access-control-allow-origin"),
        Some(b"https://anywhere.test".as_ref())
    );
    assert_eq!(find(headers, b"vary"), Some(b"origin".as_ref()));
    assert_eq!(find(headers, b"access-control-allow-credentials"), Some(b"true".as_ref()));
}

#[test]
fn exact_origin_allowed_and_denied() {
    let cors = Cors::builder()
        .allow_origin(AllowOrigin::exact(["https://example.com"]))
        .allow_methods(["GET"])
        .build()
        .unwrap();

    let ok = cors.evaluate(b"GET", Some(b"https://example.com"), None, None, false);
    assert!(matches!(ok, CorsDecision::Simple(_)));

    let denied = cors.evaluate(b"GET", Some(b"https://evil.test"), None, None, false);
    assert!(matches!(denied, CorsDecision::Rejected));
}

#[test]
fn suffix_wildcard_matches_subdomains() {
    let cors = Cors::builder()
        .allow_origin(AllowOrigin::suffix([".example.com"]))
        .allow_methods(["GET"])
        .build()
        .unwrap();

    let ok = cors.evaluate(b"GET", Some(b"https://app.example.com"), None, None, false);
    assert!(matches!(ok, CorsDecision::Simple(_)));

    let denied = cors.evaluate(b"GET", Some(b"https://evilexample.com"), None, None, false);
    assert!(matches!(denied, CorsDecision::Rejected));
}

#[test]
fn predicate_origin() {
    let cors = Cors::builder()
        .allow_origin(AllowOrigin::predicate(|origin: &[u8]| {
            origin.starts_with(b"https://")
        }))
        .allow_methods(["GET"])
        .build()
        .unwrap();

    let ok = cors.evaluate(b"GET", Some(b"https://secure.test"), None, None, false);
    assert!(matches!(ok, CorsDecision::Simple(_)));

    let denied = cors.evaluate(b"GET", Some(b"http://insecure.test"), None, None, false);
    assert!(matches!(denied, CorsDecision::Rejected));
}

#[test]
fn preflight_mirrors_requested_headers() {
    let cors = Cors::builder()
        .allow_origin(AllowOrigin::exact(["https://example.com"]))
        .allow_methods(["GET", "POST", "PUT"])
        .allow_headers(AllowHeaders::Mirror)
        .max_age(Duration::from_secs(600))
        .build()
        .unwrap();

    let decision = cors.evaluate(
        b"OPTIONS",
        Some(b"https://example.com"),
        Some(b"PUT"),
        Some(b"content-type,x-custom"),
        false,
    );
    assert!(decision.is_preflight());
    let headers = decision.headers().unwrap();
    assert_eq!(
        find(headers, b"access-control-allow-headers"),
        Some(b"content-type,x-custom".as_ref())
    );
    assert_eq!(
        find(headers, b"access-control-allow-methods"),
        Some(b"GET,POST,PUT".as_ref())
    );
    assert_eq!(find(headers, b"access-control-max-age"), Some(b"600".as_ref()));
    assert_eq!(
        find(headers, b"vary"),
        Some(b"origin, access-control-request-method, access-control-request-headers".as_ref())
    );
}

#[test]
fn preflight_explicit_header_allow_list() {
    let cors = Cors::builder()
        .allow_origin(AllowOrigin::exact(["https://example.com"]))
        .allow_methods(["GET"])
        .allow_headers(AllowHeaders::list(["content-type", "authorization"]))
        .build()
        .unwrap();

    let decision = cors.evaluate(
        b"OPTIONS",
        Some(b"https://example.com"),
        Some(b"GET"),
        Some(b"content-type"),
        false,
    );
    let headers = decision.headers().unwrap();
    assert_eq!(
        find(headers, b"access-control-allow-headers"),
        Some(b"content-type,authorization".as_ref())
    );
}

#[test]
fn expose_headers_on_simple_response_only() {
    let cors = Cors::builder()
        .allow_origin(AllowOrigin::exact(["https://example.com"]))
        .allow_methods(["GET"])
        .expose_headers(["x-request-id"])
        .build()
        .unwrap();

    let simple = cors.evaluate(b"GET", Some(b"https://example.com"), None, None, false);
    let headers = simple.headers().unwrap();
    assert_eq!(find(headers, b"access-control-expose-headers"), Some(b"x-request-id".as_ref()));
}

#[test]
fn private_network_access() {
    let cors = Cors::builder()
        .allow_origin(AllowOrigin::exact(["https://example.com"]))
        .allow_methods(["GET"])
        .allow_private_network(true)
        .build()
        .unwrap();

    let decision = cors.evaluate(
        b"OPTIONS",
        Some(b"https://example.com"),
        Some(b"GET"),
        None,
        true,
    );
    let headers = decision.headers().unwrap();
    assert_eq!(
        find(headers, b"access-control-allow-private-network"),
        Some(b"true".as_ref())
    );
}

#[test]
fn rejects_header_injection_attempts_in_origin() {
    let cors = Cors::builder()
        .allow_origin(AllowOrigin::Any)
        .allow_credentials(true) // forces echo mode, the risky path
        .allow_methods(["GET"])
        .build()
        .unwrap();

    let malicious = b"https://evil.test\r\nSet-Cookie: x=1";
    let decision = cors.evaluate(b"GET", Some(malicious), None, None, false);
    assert!(matches!(decision, CorsDecision::Rejected));
}

#[test]
fn drops_header_injection_attempts_in_mirrored_request_headers() {
    let cors = Cors::builder()
        .allow_origin(AllowOrigin::exact(["https://example.com"]))
        .allow_methods(["GET"])
        .allow_headers(AllowHeaders::Mirror)
        .build()
        .unwrap();

    let malicious = b"content-type\r\nX-Injected: yes";
    let decision = cors.evaluate(
        b"OPTIONS",
        Some(b"https://example.com"),
        Some(b"GET"),
        Some(malicious),
        false,
    );
    let headers = decision.headers().unwrap();
    assert!(find(headers, b"access-control-allow-headers").is_none());
}

#[test]
fn missing_required_fields_fail_build() {
    assert!(Cors::builder().allow_methods(["GET"]).build().is_err());
    assert!(Cors::builder()
        .allow_origin(AllowOrigin::Any)
        .build()
        .is_err());
}
