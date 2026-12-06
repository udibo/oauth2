//! The example's own wiring over stub parts: a token reader standing in
//! for introspection and a proxy client standing in for the API service.
//! The introspection wire format is covered by the crate's own tests.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests fail by panicking"
)]

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use example_app_with_external_auth::{App, Config, External, ExternalClient, ExternalUser};
use http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, HOST, LOCATION, WWW_AUTHENTICATE};
use http::{HeaderMap, Method, StatusCode};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use tower::ServiceExt as _;
use udibo_oauth2::client::{TokenBundle, UserInfoClaims};
use udibo_oauth2::error::ServiceError;
use udibo_oauth2::models::Token;
use udibo_oauth2::services::{TokenReader, async_trait};
use udibo_oauth2::transport::ReqwestHttpClient;
use udibo_oauth2_testing::bff::{TestSession, create_test_session};
use url as _;

struct Stub(HashMap<&'static str, Token<External>>);

#[async_trait]
impl TokenReader<External> for Stub {
    async fn get_token(&self, access_token: &str) -> Result<Option<Token<External>>, ServiceError> {
        Ok(self.0.get(access_token).cloned())
    }
}

fn token(value: &'static str, user: &str, scope: &str) -> (&'static str, Token<External>) {
    let mut token = Token::new(value, ExternalClient { id: "spa".into() });
    token.user = Some(ExternalUser {
        id: user.into(),
        username: Some(user.into()),
    });
    token.scope = Some(scope.parse().unwrap());
    (value, token)
}

#[derive(Debug, PartialEq, Eq)]
struct Forwarded {
    method: Method,
    uri: String,
    authorization: Option<String>,
}

struct Harness {
    app: Arc<App>,
    router: Router,
    forwarded: Arc<Mutex<Vec<Forwarded>>>,
}

impl Harness {
    fn new() -> Self {
        Self::with_config(Config::from_lookup(|_| None).unwrap())
    }

    fn with_config(config: Config) -> Self {
        let tokens = Stub(HashMap::from([
            token("user-token", "user-1", "read write"),
            token("admin-token", "user-admin", "read write admin"),
        ]));
        let forwarded = Arc::new(Mutex::new(Vec::new()));
        let seen = forwarded.clone();
        let proxy = move |request: http::Request<Body>| {
            seen.lock().unwrap().push(Forwarded {
                method: request.method().clone(),
                uri: request.uri().to_string(),
                authorization: request
                    .headers()
                    .get(AUTHORIZATION)
                    .map(|value| value.to_str().unwrap().to_owned()),
            });
            async {
                Ok::<_, Infallible>(
                    http::Response::builder()
                        .header(CONTENT_TYPE, "application/json")
                        .body(Body::from(r#"{"message":"from the api service"}"#))
                        .unwrap(),
                )
            }
        };
        let app = App::with_parts(
            config,
            Arc::new(ReqwestHttpClient::builder().build().unwrap()),
            Arc::new(tokens),
            Arc::new(proxy),
        )
        .unwrap();
        let router = app.router().unwrap();
        Self {
            app,
            router,
            forwarded,
        }
    }

    async fn session(&self, access_token: &str, sub: &str) -> String {
        let mut user = UserInfoClaims::new();
        user.insert("sub".to_owned(), sub.into());
        create_test_session(
            self.app.bff.bff(),
            TestSession::new()
                .with_tokens(TokenBundle::new(access_token))
                .with_user(user),
        )
        .await
        .unwrap()
    }

    fn csrf(&self) -> String {
        self.app.bff.bff().csrf_header_name().unwrap().to_owned()
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        cookie: Option<&str>,
        csrf: bool,
    ) -> (StatusCode, HeaderMap, String) {
        let mut request = http::Request::builder()
            .method(method)
            .uri(path)
            .header(HOST, "localhost:8003");
        if let Some(cookie) = cookie {
            request = request.header(COOKIE, cookie);
        }
        if csrf {
            request = request.header(self.csrf(), "1");
        }
        let response = self
            .router
            .clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (status, headers, String::from_utf8(bytes.to_vec()).unwrap())
    }

    async fn get(&self, path: &str, cookie: Option<&str>) -> (StatusCode, HeaderMap, Value) {
        let (status, headers, body) = self.send(Method::GET, path, cookie, true).await;
        (
            status,
            headers,
            serde_json::from_str(&body).unwrap_or(Value::Null),
        )
    }
}

#[tokio::test]
async fn home_page_offers_sign_in() {
    let (status, _, body) = Harness::new().send(Method::GET, "/", None, false).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("App with external auth"));
    assert!(body.contains(r#"action="/auth/login""#));
    assert!(body.contains(">Sign in<"));
}

#[tokio::test]
async fn home_page_explains_pairing_with_the_local_identity_provider() {
    let (_, _, body) = Harness::new().send(Method::GET, "/", None, false).await;
    assert!(body.contains("app-with-own-auth"));
    assert!(body.contains("port 8001"));
}

#[tokio::test]
async fn session_is_signed_out_without_a_cookie() {
    let (status, _, body) = Harness::new().get("/auth/session", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({ "isAuthenticated": false, "user": null }));
}

#[tokio::test]
async fn login_redirects_to_the_identity_providers_authorization_endpoint() {
    let (status, headers, _) = Harness::new()
        .send(Method::POST, "/auth/login?return_to=/welcome", None, false)
        .await;
    assert_eq!(status, StatusCode::FOUND);
    let location = headers[LOCATION].to_str().unwrap();
    assert!(
        location.starts_with("http://localhost:8001/oauth2/authorize?"),
        "{location}"
    );
    assert!(location.contains("client_id=spa"), "{location}");
    assert!(
        location.contains("redirect_uri=http%3A%2F%2Flocalhost%3A8003%2Fauth%2Fcallback"),
        "{location}"
    );
}

#[tokio::test]
async fn login_follows_the_configured_identity_provider() {
    let config = Config::from_lookup(|name| {
        (name == "IDP_BASE_URL").then(|| "https://id.example.com".to_owned())
    })
    .unwrap();
    let (_, headers, _) = Harness::with_config(config)
        .send(Method::POST, "/auth/login", None, false)
        .await;
    assert!(
        headers[LOCATION]
            .to_str()
            .unwrap()
            .starts_with("https://id.example.com/oauth2/authorize?")
    );
}

#[tokio::test]
async fn me_needs_a_session() {
    let (status, _, _) = Harness::new().get("/api/me", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn me_answers_for_a_session_whose_token_is_active() {
    let harness = Harness::new();
    let cookie = harness.session("user-token", "user-1").await;
    let (status, _, body) = harness.get("/api/me", Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["sub"], "user-1");
    assert_eq!(body["client"], "spa");
    assert_eq!(body["scope"], "read write");
}

#[tokio::test]
async fn admin_refuses_a_token_without_admin_scope() {
    let harness = Harness::new();
    let cookie = harness.session("user-token", "user-1").await;
    let (status, headers, _) = harness.get("/api/admin", Some(&cookie)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        headers[WWW_AUTHENTICATE]
            .to_str()
            .unwrap()
            .contains("insufficient_scope")
    );
}

#[tokio::test]
async fn admin_answers_for_an_admin_token() {
    let harness = Harness::new();
    let cookie = harness.session("admin-token", "user-admin").await;
    let (status, _, body) = harness.get("/api/admin", Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["sub"], "user-admin");
    assert!(body["scope"].as_str().unwrap().contains("admin"));
}

#[tokio::test]
async fn write_answers_for_a_token_with_write_scope() {
    let harness = Harness::new();
    let cookie = harness.session("user-token", "user-1").await;
    let (status, _, body) = harness.get("/api/write", Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["message"], "Required scope: write.");
}

#[tokio::test]
async fn me_refuses_a_token_the_identity_provider_calls_inactive() {
    let harness = Harness::new();
    let cookie = harness.session("unknown-token", "anyone").await;
    let (status, _, _) = harness.get("/api/me", Some(&cookie)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn protected_routes_refuse_a_session_cookie_without_the_csrf_header() {
    let harness = Harness::new();
    let cookie = harness.session("user-token", "user-1").await;
    let (status, _, body) = harness
        .send(Method::GET, "/api/me", Some(&cookie), false)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.contains("csrf_validation_failed"), "{body}");
}

#[tokio::test]
async fn remote_api_needs_a_session_and_never_calls_the_api_service() {
    let harness = Harness::new();
    let (status, headers, body) = harness.get("/remote-api/private", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
        headers[WWW_AUTHENTICATE]
            .to_str()
            .unwrap()
            .contains("invalid_token")
    );
    assert_eq!(body["error"], "invalid_token");
    assert!(harness.forwarded.lock().unwrap().is_empty());
}

#[tokio::test]
async fn remote_api_refuses_a_session_cookie_without_the_csrf_header() {
    let harness = Harness::new();
    let cookie = harness.session("user-token", "user-1").await;
    let (status, _, body) = harness
        .send(Method::GET, "/remote-api/private", Some(&cookie), false)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.contains("csrf_validation_failed"), "{body}");
    assert!(harness.forwarded.lock().unwrap().is_empty());
}

#[tokio::test]
async fn remote_api_forwards_the_sessions_access_token_to_the_api_service() {
    let harness = Harness::new();
    let cookie = harness.session("session-access-token", "user-1").await;
    let (status, _, body) = harness
        .get("/remote-api/private?verbose=1", Some(&cookie))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({ "message": "from the api service" }));
    assert_eq!(
        *harness.forwarded.lock().unwrap(),
        vec![Forwarded {
            method: Method::GET,
            uri: "http://localhost:8002/api/private?verbose=1".to_owned(),
            authorization: Some("Bearer session-access-token".to_owned()),
        }]
    );
}

#[test]
fn config_defaults_pair_with_the_local_examples() {
    let config = Config::from_lookup(|_| None).unwrap();
    assert_eq!(config.port, 8003);
    assert_eq!(config.public_url, "http://localhost:8003");
    assert_eq!(config.idp_base_url, "http://localhost:8001");
    assert_eq!(config.idp_client_id, "spa");
    assert_eq!(config.idp_client_secret, "spa-secret");
    assert_eq!(config.api_service_url, "http://localhost:8002/api");
}

#[test]
fn config_reduces_origins_and_trims_the_api_service_url() {
    let config = Config::from_lookup(|name| {
        match name {
            "PORT" => Some("9000"),
            "PUBLIC_URL" => Some("https://app.example.com/ignored/path"),
            "IDP_BASE_URL" => Some("https://id.example.com/"),
            "API_SERVICE_URL" => Some("https://api.example.com/v1/"),
            _ => None,
        }
        .map(str::to_owned)
    })
    .unwrap();
    assert_eq!(config.port, 9000);
    assert_eq!(config.public_url, "https://app.example.com");
    assert_eq!(config.idp_base_url, "https://id.example.com");
    assert_eq!(config.api_service_url, "https://api.example.com/v1");
}

#[test]
fn config_reports_every_malformed_variable() {
    let problems = Config::from_lookup(|name| {
        match name {
            "PORT" => Some("http"),
            "HOST" => Some("localhost"),
            "IDP_BASE_URL" => Some("ftp://id.example.com"),
            "API_SERVICE_URL" => Some("not a url"),
            _ => None,
        }
        .map(str::to_owned)
    })
    .unwrap_err();
    assert_eq!(problems.len(), 4, "{problems:?}");
    for name in ["PORT", "HOST", "IDP_BASE_URL", "API_SERVICE_URL"] {
        assert!(problems.iter().any(|problem| problem.starts_with(name)));
    }
}
