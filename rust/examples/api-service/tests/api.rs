//! The api-service routes over a stub token reader, and once end to end
//! through introspection against a local endpoint.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests fail by panicking"
)]

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::routing::post;
use example_api_service::{
    Config, Example, ExampleClient, ExampleUser, app, introspecting_server, server,
};
use http::header::{AUTHORIZATION, HOST, WWW_AUTHENTICATE};
use http::{HeaderMap, StatusCode};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use tower::ServiceExt as _;
use udibo_oauth2::error::ServiceError;
use udibo_oauth2::models::Token;
use udibo_oauth2::services::{TokenReader, async_trait};
use url as _;

struct Stub(HashMap<&'static str, Token<Example>>);

#[async_trait]
impl TokenReader<Example> for Stub {
    async fn get_token(&self, access_token: &str) -> Result<Option<Token<Example>>, ServiceError> {
        Ok(self.0.get(access_token).cloned())
    }
}

fn token(value: &'static str, scope: &str) -> (&'static str, Token<Example>) {
    let mut token = Token::new(value, ExampleClient { id: "spa".into() });
    token.user = Some(ExampleUser {
        id: "user-alice".into(),
        username: Some("alice".into()),
    });
    token.scope = Some(scope.parse().unwrap());
    (value, token)
}

fn stubbed() -> Router {
    let tokens = Stub(HashMap::from([
        token("read-token", "read"),
        token("write-token", "read write"),
        token("admin-token", "admin"),
    ]));
    app(Arc::new(server(Arc::new(tokens)).unwrap())).unwrap()
}

async fn get(router: Router, path: &str, token: Option<&str>) -> (StatusCode, HeaderMap, Value) {
    let mut request = http::Request::get(path).header(HOST, "localhost:8002");
    if let Some(token) = token {
        request = request.header(AUTHORIZATION, format!("Bearer {token}"));
    }
    let response = router
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, headers, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
async fn public_needs_no_token() {
    let (status, _, body) = get(stubbed(), "/api/public", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["message"], "Public endpoint: no token required.");
}

#[tokio::test]
async fn private_refuses_a_request_without_a_token() {
    let (status, headers, _) = get(stubbed(), "/api/private", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(headers[WWW_AUTHENTICATE], "Bearer realm=\"Example API\"");
}

#[tokio::test]
async fn private_refuses_an_unknown_token() {
    let (status, _, body) = get(stubbed(), "/api/private", Some("forged")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "invalid_token");
}

#[tokio::test]
async fn private_answers_any_valid_token_with_who_it_was_issued_to() {
    let (status, _, body) = get(stubbed(), "/api/private", Some("read-token")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({
            "message": "Protected endpoint: any valid token.",
            "client": "spa",
            "user": "user-alice",
            "scope": "read",
        })
    );
}

#[tokio::test]
async fn write_and_admin_require_their_scope() {
    for (path, refused, accepted) in [
        ("/api/write", "read-token", "write-token"),
        ("/api/admin", "write-token", "admin-token"),
    ] {
        let (status, headers, body) = get(stubbed(), path, Some(refused)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
        assert_eq!(body["error"], "insufficient_scope", "{path}");
        let scope = path.trim_start_matches("/api/");
        assert!(
            headers[WWW_AUTHENTICATE]
                .to_str()
                .unwrap()
                .contains(&format!("scope=\"{scope}\"")),
            "{path}"
        );
        let (status, _, _) = get(stubbed(), path, Some(accepted)).await;
        assert_eq!(status, StatusCode::OK, "{path}");
    }
}

#[tokio::test]
async fn introspects_tokens_at_the_configured_authorization_server() {
    let introspection = Router::new().route(
        "/oauth2/introspect",
        post(|headers: HeaderMap, form: String| async move {
            let expected = "Basic YXBpOmFwaS1zZWNyZXQ=";
            if headers
                .get(AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                != Some(expected)
            {
                return (
                    StatusCode::UNAUTHORIZED,
                    axum::Json(json!({ "error": "invalid_client" })),
                );
            }
            let answer = if form == "token=live-token" {
                json!({
                    "active": true,
                    "token_type": "Bearer",
                    "client_id": "spa",
                    "sub": "user-bob",
                    "username": "bob",
                    "scope": "read write",
                })
            } else {
                json!({ "active": false })
            };
            (StatusCode::OK, axum::Json(answer))
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let serving = tokio::spawn(async move { axum::serve(listener, introspection).await });

    let config = Config::from_lookup(|name| match name {
        "AUTH_SERVER_URL" => Some(format!("http://{address}")),
        "CLIENT_ID" => Some("api".into()),
        "CLIENT_SECRET" => Some("api-secret".into()),
        _ => None,
    })
    .unwrap();
    let router = app(Arc::new(introspecting_server(&config).unwrap())).unwrap();

    let (status, _, body) = get(router.clone(), "/api/write", Some("live-token")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["user"], "user-bob");
    assert_eq!(body["scope"], "read write");
    let (status, _, body) = get(router, "/api/private", Some("revoked-token")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "invalid_token");
    serving.abort();
}

#[test]
fn config_defaults_pair_the_service_with_the_local_identity_provider() {
    let config = Config::from_lookup(|_| None).unwrap();
    assert_eq!(config.port, 8002);
    assert_eq!(config.host, IpAddr::from([127, 0, 0, 1]));
    assert_eq!(
        config.introspection_endpoint().as_str(),
        "http://localhost:8001/oauth2/introspect"
    );
    assert_eq!(config.client_id, "spa");
    assert_eq!(config.client_secret, "spa-secret");
}

#[test]
fn config_lists_every_invalid_variable_at_once() {
    let problems = Config::from_lookup(|name| match name {
        "PORT" => Some("eighty".into()),
        "HOST" => Some("localhost".into()),
        "AUTH_SERVER_URL" => Some("ftp://idp.example".into()),
        "CLIENT_ID" => Some(String::new()),
        _ => None,
    })
    .unwrap_err();
    assert_eq!(
        problems,
        [
            "PORT must be a port number, not \"eighty\"",
            "HOST must be an IP address, not \"localhost\"",
            "AUTH_SERVER_URL must be an http or https URL, not \"ftp://idp.example\"",
            "CLIENT_ID must not be empty",
        ]
    );
}
