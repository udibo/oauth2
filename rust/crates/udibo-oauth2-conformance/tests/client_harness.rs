//! The client harness's control API (`conformance/HARNESS.md`). The client
//! behavior behind it is what the conformance runner checks.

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
use udibo_oauth2_conformance::client::router;

fn block_on<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

fn send(app: &Router, method: Method, path: &str, body: Option<&Value>) -> (StatusCode, Value) {
    let request = http::Request::builder()
        .method(method)
        .uri(path)
        .header(HOST, "127.0.0.1:4001")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(body.map(Value::to_string).unwrap_or_default()))
        .unwrap();
    block_on(async {
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    })
}

fn post(app: &Router, path: &str, body: &Value) -> (StatusCode, Value) {
    send(app, Method::POST, path, Some(body))
}

fn harness() -> Router {
    router("http://127.0.0.1:4001".to_owned())
}

#[test]
fn names_its_language_and_role() {
    let (status, body) = send(&harness(), Method::GET, "/__conformance/info", None);
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({ "language": "rust", "role": "client" }));
}

#[test]
fn answers_control_requests_only_by_post() {
    let (status, body) = send(&harness(), Method::GET, "/__conformance/client/reset", None);
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(body["error"], "invalid_request");
}

#[test]
fn refuses_a_command_before_configure_and_an_unknown_one_after() {
    let app = harness();
    let (status, body) = post(&app, "/__conformance/client/authorize", &json!({}));
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "client_error");
    assert_eq!(body["error_description"], "configure first");

    let configure = json!({ "issuer": "http://127.0.0.1:9", "client_id": "rp" });
    assert_eq!(
        post(&app, "/__conformance/client/configure", &configure).0,
        StatusCode::OK
    );
    let (status, body) = post(&app, "/__conformance/client/teleport", &json!({}));
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error_description"], "no client command teleport");

    assert_eq!(
        post(&app, "/__conformance/client/reset", &json!({})).0,
        StatusCode::OK
    );
    let (_, body) = post(&app, "/__conformance/client/authorize", &json!({}));
    assert_eq!(body["error_description"], "configure first");
}

#[test]
fn refuses_a_configuration_it_cannot_honour() {
    let app = harness();
    for configure in [
        json!({ "issuer": "http://127.0.0.1:9", "client_id": "rp", "client_secret": "s", "token_endpoint_auth_method": "client_secret_post" }),
        json!({ "client_id": "rp" }),
    ] {
        let (status, body) = post(&app, "/__conformance/client/configure", &configure);
        assert_eq!(status, StatusCode::BAD_REQUEST, "{configure}");
        assert_eq!(body["error"], "client_error", "{configure}");
    }
}

#[test]
fn reports_a_refused_private_address_as_a_client_error() {
    let app = harness();
    let configure = json!({
        "issuer": "http://127.0.0.1:9",
        "client_id": "rp",
        "redirect_uri": "https://rp.example/callback",
        "allow_private_network": false,
    });
    assert_eq!(
        post(&app, "/__conformance/client/configure", &configure).0,
        StatusCode::OK
    );
    let (status, body) = post(
        &app,
        "/__conformance/client/authorize",
        &json!({ "scope": "openid" }),
    );
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "client_error");
}

#[test]
fn moves_its_clock_and_puts_it_back_on_reset() {
    let app = harness();
    let (status, body) = post(&app, "/__conformance/clock", &json!({ "set": 100 }));
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["now"], 100);
    let (status, body) = post(&app, "/__conformance/clock", &json!({ "advance": -1 }));
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_request");
    post(&app, "/__conformance/client/reset", &json!({}));
    let (_, body) = post(&app, "/__conformance/clock", &json!({ "advance": 1 }));
    assert_eq!(body["now"], 1_767_225_601);
}
