//! The server harness's control API (`conformance/HARNESS.md`). The
//! protocol behavior behind it is what the conformance runner checks.
//! The default seed signs with RS256, which the rust-crypto backend cannot
//! do (it verifies RSA only), so these run on aws-lc-rs.

#![cfg(feature = "aws-lc-rs")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests fail by panicking"
)]

use axum::Router;
use axum::body::{Body, to_bytes};
use http::header::{CONTENT_TYPE, HOST};
use http::{Method, StatusCode};
use serde_json::{Value, json};
use tower::ServiceExt as _;
use udibo_oauth2_conformance::server::router;

const ORIGIN: &str = "http://127.0.0.1:4000";
const DEFAULT_SEED: &str = include_str!("../../../../conformance/fixtures/seeds/default.json");

fn block_on<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(future)
}

fn send(app: &Router, method: Method, path: &str, body: Option<&str>) -> (StatusCode, Value) {
    let mut request = http::Request::builder()
        .method(method)
        .uri(path)
        .header(HOST, "127.0.0.1:4000");
    if body.is_some() {
        request = request.header(CONTENT_TYPE, "application/json");
    }
    let request = request
        .body(Body::from(body.unwrap_or_default().to_owned()))
        .unwrap();
    block_on(async {
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or(Value::Null)
        };
        (status, json)
    })
}

fn post(app: &Router, path: &str, body: &Value) -> (StatusCode, Value) {
    send(app, Method::POST, path, Some(&body.to_string()))
}

fn seeded() -> Router {
    let app = router(ORIGIN.to_owned());
    let (status, _) = send(
        &app,
        Method::POST,
        "/__conformance/reset",
        Some(DEFAULT_SEED),
    );
    assert_eq!(status, StatusCode::NO_CONTENT);
    app
}

#[test]
fn protocol_endpoints_answer_not_seeded_until_the_first_reset() {
    let app = router(ORIGIN.to_owned());
    let (status, body) = send(
        &app,
        Method::GET,
        "/.well-known/oauth-authorization-server",
        None,
    );
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, json!({ "error": "not_seeded" }));
}

#[test]
fn info_names_the_language() {
    let app = router(ORIGIN.to_owned());
    let (status, body) = send(&app, Method::GET, "/__conformance/info", None);
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["language"], "rust");
    assert!(body["version"].is_string());
    assert!(body["features"].is_array());
}

#[test]
fn a_reset_serves_the_seed_with_the_harness_origin_as_issuer() {
    let app = seeded();
    let (status, body) = send(
        &app,
        Method::GET,
        "/.well-known/oauth-authorization-server",
        None,
    );
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["issuer"], ORIGIN);
    assert_eq!(body["token_endpoint"], format!("{ORIGIN}/token"));
}

#[test]
fn a_seed_the_harness_cannot_build_is_refused_and_leaves_it_unseeded() {
    let app = seeded();
    let mut seed: Value = serde_json::from_str(DEFAULT_SEED).unwrap();
    seed["options"] = json!({ "pkce_plain": true });
    let (status, body) = post(&app, "/__conformance/reset", &seed);
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_request");
    assert_eq!(
        body["error_description"],
        "option pkce_plain is not supported by this harness yet"
    );
    let (status, _) = send(
        &app,
        Method::GET,
        "/.well-known/oauth-authorization-server",
        None,
    );
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

#[test]
fn refuses_deterministic_randomness_unknown_grants_and_bad_options() {
    let app = router(ORIGIN.to_owned());
    let base: Value = serde_json::from_str(DEFAULT_SEED).unwrap();
    let mut random = base.clone();
    random["random"] = json!({ "seed": "x" });
    let mut grant = base.clone();
    grant["clients"][0]["grant_types"] = json!(["implicit"]);
    let mut lifetime = base;
    lifetime["options"] = json!({ "access_token_lifetime": "soon" });
    for seed in [random, grant, lifetime] {
        let (status, _) = post(&app, "/__conformance/reset", &seed);
        assert_eq!(status, StatusCode::BAD_REQUEST, "{seed}");
    }
}

#[test]
fn the_clock_starts_at_the_default_and_moves_only_when_told() {
    let app = seeded();
    let (status, body) = post(&app, "/__conformance/clock", &json!({ "advance": 60 }));
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({ "now": 1_767_225_660_u64 }));
    let (status, body) = post(&app, "/__conformance/clock", &json!({ "set": 100 }));
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({ "now": 100 }));
    let (status, _) = post(&app, "/__conformance/clock", &json!({ "advance": 0 }));
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[test]
fn control_requests_are_json_posts_to_known_routes_after_a_reset() {
    let app = router(ORIGIN.to_owned());
    let (status, _) = send(&app, Method::GET, "/__conformance/reset", None);
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    let (status, body) = send(&app, Method::POST, "/__conformance/reset", Some("{"));
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error_description"], "the body must be JSON");
    let (status, _) = post(&app, "/__conformance/nothing", &json!({}));
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, body) = post(&app, "/__conformance/login", &json!({ "user": null }));
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error_description"], "reset first");
}

#[test]
fn login_takes_the_seed_shape_and_device_refuses_an_unknown_user_code() {
    let app = seeded();
    let (status, _) = post(
        &app,
        "/__conformance/login",
        &json!({ "user": "user-bob", "approve": ["read"], "amr": ["pwd"] }),
    );
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = post(
        &app,
        "/__conformance/login",
        &json!({ "user": null, "approve": "maybe" }),
    );
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body) = post(
        &app,
        "/__conformance/device",
        &json!({ "user_code": "NOPE-NOPE", "approve": "requested" }),
    );
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error_description"], "unknown user_code");
}
