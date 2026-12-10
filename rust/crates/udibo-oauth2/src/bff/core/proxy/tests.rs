#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests fail by panicking"
)]

use http::StatusCode;
use http::header::{HeaderMap, HeaderValue};
use url::Url;

use super::{
    DEFAULT_PROXY_FORWARD_HEADERS, ProxyPathError, build_downstream_headers,
    build_upstream_headers, is_invalid_token_challenge, resolve_forward_headers, resolve_proxy_url,
};

#[test]
fn reads_the_shared_proxy_url_vectors() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../conformance/vectors/bff-proxy-url.json"
    );
    let file: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    for case in file["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let base = Url::parse(case["base"].as_str().unwrap()).unwrap();
        let resolved = resolve_proxy_url(
            &base,
            case["request_url"].as_str().unwrap(),
            case["strip_prefix"].as_str(),
        );
        match (case["url"].as_str(), case["error"].as_str()) {
            (Some(url), _) => assert_eq!(resolved.map(String::from).as_deref(), Ok(url), "{name}"),
            (None, Some(error)) => {
                assert_eq!(resolved.unwrap_err().to_string(), error, "{name}");
            }
            _ => panic!("{name} has neither url nor error"),
        }
    }
}

#[test]
fn refuses_an_unparsable_request_url() {
    let base = Url::parse("https://api.example.com").unwrap();
    assert_eq!(
        resolve_proxy_url(&base, "not a url", None),
        Err(ProxyPathError::InvalidUrl)
    );
}

#[test]
fn refuses_an_origin_form_target_that_climbs_out_of_its_mount() {
    let base = Url::parse("https://api.example.com").unwrap();
    for target in ["/api/../admin", "/api/%2E%2E/admin", "/api/.\\x", "/api/."] {
        assert_eq!(
            resolve_proxy_url(&base, target, None),
            Err(ProxyPathError::DotSegment),
            "{target}"
        );
    }
}

fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in pairs {
        map.append(
            http::header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_str(value).unwrap(),
        );
    }
    map
}

#[test]
fn never_forwards_credentials_hop_by_hop_headers_or_the_csrf_header() {
    let listed: Vec<String> = [
        "Accept",
        "Cookie",
        "Authorization",
        "Host",
        "Connection",
        "X-CSRF",
        "X-Tenant",
    ]
    .iter()
    .map(|name| (*name).to_owned())
    .collect();
    let allowed = resolve_forward_headers(Some(&listed), Some("X-CSRF")).unwrap();
    let mut names: Vec<&str> = allowed
        .iter()
        .map(http::header::HeaderName::as_str)
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["accept", "x-tenant"]);
}

#[test]
fn defaults_to_the_documented_forward_list() {
    let allowed = resolve_forward_headers(None, None).unwrap();
    assert_eq!(allowed.len(), DEFAULT_PROXY_FORWARD_HEADERS.len());
}

#[test]
fn refuses_a_forward_header_that_is_not_a_header_name() {
    let listed = vec!["bad header".to_owned()];
    assert!(resolve_forward_headers(Some(&listed), None).is_err());
}

#[test]
fn replaces_an_inbound_authorization_with_the_session_token() {
    let allowed = resolve_forward_headers(None, None).unwrap();
    let inbound = headers(&[
        ("authorization", "Bearer browser"),
        ("cookie", "oauth2_session=s"),
        ("accept", "application/json"),
        ("accept", "text/plain"),
    ]);
    let upstream = build_upstream_headers(&inbound, &allowed, "session-token").unwrap();
    assert_eq!(upstream["authorization"], "Bearer session-token");
    assert_eq!(upstream["accept"], "application/json, text/plain");
    assert!(upstream.get("cookie").is_none());
}

#[test]
fn drops_set_cookie_hop_by_hop_and_connection_named_headers_coming_back() {
    let base = Url::parse("https://api.example.com/v1").unwrap();
    let upstream_url = Url::parse("https://api.example.com/v1/things").unwrap();
    let upstream = headers(&[
        ("set-cookie", "a=b"),
        ("connection", "close, x-internal"),
        ("x-internal", "1"),
        ("content-encoding", "gzip"),
        ("content-length", "10"),
        ("etag", "\"v1\""),
        ("location", "https://api.example.com/v1/things/2?x=1"),
        ("cache-control", "max-age=60"),
        ("vary", "Accept"),
    ]);
    let down = build_downstream_headers(&upstream, true, &upstream_url, &base, "/api");
    for gone in [
        "set-cookie",
        "connection",
        "x-internal",
        "content-encoding",
        "content-length",
    ] {
        assert!(down.get(gone).is_none(), "{gone}");
    }
    assert_eq!(down["etag"], "\"v1\"");
    assert_eq!(down["location"], "/api/things/2?x=1");
    assert_eq!(down["cache-control"], "private, max-age=60");
    assert_eq!(down["vary"], "Accept, Cookie");
    assert_eq!(down["x-content-type-options"], "nosniff");

    let bodyless = build_downstream_headers(&upstream, false, &upstream_url, &base, "/api");
    assert_eq!(bodyless["content-length"], "10");
}

#[test]
fn leaves_locations_outside_the_base_alone() {
    let base = Url::parse("https://api.example.com/v1").unwrap();
    let upstream_url = Url::parse("https://api.example.com/v1/things").unwrap();
    for location in ["https://other.example/x", "/v2/elsewhere", "/v10/x"] {
        let down = build_downstream_headers(
            &headers(&[("location", location)]),
            false,
            &upstream_url,
            &base,
            "/api",
        );
        assert_eq!(down["location"], location);
    }
}

#[test]
fn keeps_an_upstream_that_is_already_private_or_no_store() {
    let base = Url::parse("https://api.example.com").unwrap();
    for value in ["private, max-age=60", "no-store", "Private, max-age=5"] {
        let down = build_downstream_headers(
            &headers(&[("cache-control", value), ("vary", "*")]),
            false,
            &base,
            &base,
            "",
        );
        assert_eq!(down["cache-control"], value);
        assert_eq!(down["vary"], "*");
    }
}

#[test]
fn marks_a_field_qualified_private_response_private_and_drops_shared_cache_directives() {
    let base = Url::parse("https://api.example.com").unwrap();
    let down = build_downstream_headers(
        &headers(&[(
            "cache-control",
            "public, private=\"x-user\", s-maxage=600, max-age=60",
        )]),
        false,
        &base,
        &base,
        "",
    );
    assert_eq!(
        down["cache-control"],
        "private, private=\"x-user\", max-age=60"
    );
}

#[test]
fn drops_upstream_cors_headers() {
    let base = Url::parse("https://api.example.com").unwrap();
    let down = build_downstream_headers(
        &headers(&[
            ("access-control-allow-origin", "https://evil.example"),
            ("access-control-allow-credentials", "true"),
            ("etag", "\"v1\""),
        ]),
        false,
        &base,
        &base,
        "",
    );
    assert!(down.get("access-control-allow-origin").is_none());
    assert!(down.get("access-control-allow-credentials").is_none());
    assert_eq!(down["etag"], "\"v1\"");
}

#[test]
fn never_rewrites_a_location_into_a_protocol_relative_url() {
    let base = Url::parse("https://api.example.com/v1").unwrap();
    let upstream_url = Url::parse("https://api.example.com/v1/things").unwrap();
    for location in [
        "/v1//evil.example/x",
        "https://api.example.com/v1//evil.example/x",
    ] {
        let down = build_downstream_headers(
            &headers(&[("location", location)]),
            false,
            &upstream_url,
            &base,
            "",
        );
        assert_eq!(down["location"], location);
    }
}

#[test]
fn recognizes_only_invalid_token_challenges() {
    let challenge = |value: &str| headers(&[("www-authenticate", value)]);
    let unauthorized = StatusCode::UNAUTHORIZED;
    assert!(is_invalid_token_challenge(
        unauthorized,
        &challenge("Bearer error=\"invalid_token\"")
    ));
    assert!(is_invalid_token_challenge(
        unauthorized,
        &challenge("Bearer realm=\"x\", ERROR = invalid_token")
    ));
    assert!(!is_invalid_token_challenge(
        unauthorized,
        &challenge("Bearer error=\"insufficient_scope\"")
    ));
    assert!(!is_invalid_token_challenge(unauthorized, &HeaderMap::new()));
    assert!(!is_invalid_token_challenge(
        StatusCode::FORBIDDEN,
        &challenge("Bearer error=\"invalid_token\"")
    ));
}
