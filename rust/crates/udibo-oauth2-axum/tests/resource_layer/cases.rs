#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests fail by panicking"
)]

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::body::Body;
use axum::routing::{get, post};
use futures_executor::block_on;
use http::header::{AUTHORIZATION, CONTENT_TYPE, HOST, WWW_AUTHENTICATE};
use http::request::Parts;
use http::{Method, StatusCode};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use tower::ServiceExt as _;
use udibo_oauth2::OAuth2Types;
use udibo_oauth2::error::ServiceError;
use udibo_oauth2::models::{Client, RequireConditions, Token};
use udibo_oauth2::resource::ResourceServer;
use udibo_oauth2::services::{Resolver, ResourceContext, TokenReader, async_trait};
use udibo_oauth2_axum::resource::{Protect, Protected, Require};
use udibo_oauth2_testing as _;

#[derive(Clone, Debug, PartialEq, Eq)]
struct App;

#[derive(Clone, Debug, PartialEq, Eq)]
struct TestClient;

impl Client for TestClient {
    fn id(&self) -> &str {
        "client"
    }
}

impl OAuth2Types for App {
    type Client = TestClient;
    type User = String;
}

const STORE_MARKER: &str = "db-host-7 password=hunter2";

struct Tokens(HashMap<String, Token<App>>);

#[async_trait]
impl TokenReader<App> for Tokens {
    async fn get_token(&self, access_token: &str) -> Result<Option<Token<App>>, ServiceError> {
        if access_token == "store-down-token" {
            return Err(std::io::Error::other(STORE_MARKER).into());
        }
        Ok(self.0.get(access_token).cloned())
    }
}

struct Context(Arc<Tokens>);

impl ResourceContext<App> for Context {
    type TokenReader = Tokens;

    fn token_reader(&self) -> &Tokens {
        &self.0
    }
}

struct CountingResolver {
    tokens: Arc<Tokens>,
    resolved: Arc<AtomicUsize>,
}

#[async_trait]
impl Resolver<App> for CountingResolver {
    type Context = Context;

    async fn resolve(&self, _request: &Parts) -> Result<Context, ServiceError> {
        self.resolved.fetch_add(1, Ordering::SeqCst);
        Ok(Context(self.tokens.clone()))
    }
}

type Server = ResourceServer<App, CountingResolver>;

fn token(value: &str, scope: &str, claims: Option<Value>) -> Token<App> {
    let mut token = Token::new(value, TestClient);
    token.user = Some("alice".to_owned());
    token.scope = Some(scope.parse().unwrap());
    token.claims = claims.map(|claims| claims.as_object().unwrap().clone());
    token
}

fn server() -> (Arc<Server>, Arc<AtomicUsize>) {
    let tokens = [
        token("read-token", "read", None),
        token("write-token", "read write", None),
        token(
            "editor-token",
            "read",
            Some(json!({ "permissions": ["posts:write"] })),
        ),
    ]
    .into_iter()
    .map(|token| (token.access_token.expose_secret().to_owned(), token))
    .collect();
    let resolved = Arc::new(AtomicUsize::new(0));
    let resolver = CountingResolver {
        tokens: Arc::new(Tokens(tokens)),
        resolved: resolved.clone(),
    };
    let server = ResourceServer::new(resolver)
        .with_max_token_body_bytes(64)
        .with_realm("api")
        .unwrap();
    (Arc::new(server), resolved)
}

async fn me(Protected(authenticated): Protected<App>) -> String {
    format!(
        "{} {}",
        authenticated.user().unwrap(),
        authenticated.scope().unwrap()
    )
}

async fn echo(Protected(authenticated): Protected<App>, body: String) -> String {
    format!("{} {body}", authenticated.user().unwrap())
}

fn app(server: &Arc<Server>) -> Router {
    Router::new()
        .route("/me", get(me))
        .route("/echo", post(echo))
        .layer(Protect::new(server.clone()))
}

fn request(method: Method, uri: &str, token: Option<&str>) -> http::request::Builder {
    let builder = http::Request::builder()
        .method(method)
        .uri(uri)
        .header(HOST, "api.example.com");
    match token {
        Some(token) => builder.header(AUTHORIZATION, format!("Bearer {token}")),
        None => builder,
    }
}

struct Answer {
    status: StatusCode,
    challenge: Option<String>,
    body: String,
}

fn send(router: Router, request: http::Request<Body>) -> Answer {
    block_on(async {
        let response = router.oneshot(request).await.unwrap();
        let status = response.status();
        let challenge = response
            .headers()
            .get(WWW_AUTHENTICATE)
            .map(|value| value.to_str().unwrap().to_owned());
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        Answer {
            status,
            challenge,
            body: String::from_utf8(bytes.to_vec()).unwrap(),
        }
    })
}

fn error_code(answer: &Answer) -> String {
    let body: Value = serde_json::from_str(&answer.body).unwrap();
    body["error"].as_str().unwrap().to_owned()
}

#[test]
fn passes_a_valid_token_and_hands_the_handler_what_it_grants() {
    let (server, _) = server();
    let answer = send(
        app(&server),
        request(Method::GET, "/me", Some("read-token"))
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.body, "alice read");
}

#[test]
fn answers_401_with_a_challenge_when_no_token_is_presented() {
    let (server, _) = server();
    let answer = send(
        app(&server),
        request(Method::GET, "/me", None)
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    assert_eq!(answer.challenge.as_deref(), Some("Bearer realm=\"api\""));
}

#[test]
fn answers_401_invalid_token_for_an_unknown_token() {
    let (server, _) = server();
    let answer = send(
        app(&server),
        request(Method::GET, "/me", Some("forged"))
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    assert_eq!(error_code(&answer), "invalid_token");
    assert!(
        answer
            .challenge
            .unwrap()
            .contains("error=\"invalid_token\"")
    );
}

#[test]
fn answers_403_insufficient_scope_naming_the_scope_protect_requires() {
    let (server, _) = server();
    let router = Router::new()
        .route("/me", get(me))
        .layer(Protect::new(server.clone()).with_scope("write".parse().unwrap()));
    let refused = send(
        router.clone(),
        request(Method::GET, "/me", Some("read-token"))
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&refused), "insufficient_scope");
    assert!(refused.challenge.unwrap().contains("scope=\"write\""));
    let passed = send(
        router,
        request(Method::GET, "/me", Some("write-token"))
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(passed.status, StatusCode::OK);
}

#[test]
fn accepts_a_token_in_a_form_body_and_passes_the_body_on_unchanged() {
    let (server, _) = server();
    let answer = send(
        app(&server),
        request(Method::POST, "/echo", None)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from("access_token=read-token&note=hi"))
            .unwrap(),
    );
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.body, "alice access_token=read-token&note=hi");
}

#[test]
fn refuses_a_form_body_token_past_the_limit() {
    let (server, _) = server();
    let padding = "x".repeat(80);
    let answer = send(
        app(&server),
        request(Method::POST, "/echo", None)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!("access_token=read-token&pad={padding}")))
            .unwrap(),
    );
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
}

#[test]
fn passes_a_large_body_through_when_the_token_is_in_the_header() {
    let (server, _) = server();
    let large = "y".repeat(10_000);
    let answer = send(
        app(&server),
        request(Method::POST, "/echo", Some("read-token"))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(large.clone()))
            .unwrap(),
    );
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.body, format!("alice {large}"));
}

#[test]
fn refuses_a_target_naming_another_host_before_resolving() {
    let (server, resolved) = server();
    let answer = send(
        app(&server),
        request(Method::GET, "http://evil.example/me", Some("read-token"))
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert_eq!(error_code(&answer), "invalid_request");
    assert_eq!(resolved.load(Ordering::SeqCst), 0);
}

#[test]
fn serves_a_target_that_names_the_host_in_the_host_header() {
    let (server, resolved) = server();
    let answer = send(
        app(&server),
        request(Method::GET, "http://api.example.com/me", Some("read-token"))
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(resolved.load(Ordering::SeqCst), 1);
}

#[test]
fn keeps_the_path_left_after_a_nest_prefix_for_the_handler() {
    let (server, resolved) = server();
    let inner = Router::new()
        .route(
            "/path",
            get(|uri: http::Uri| async move { uri.path().to_owned() }),
        )
        .layer(Protect::new(server.clone()));
    let answer = send(
        Router::new().nest("/api", inner),
        request(Method::GET, "/api/path", Some("read-token"))
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.body, "/path");
    assert_eq!(resolved.load(Ordering::SeqCst), 1);
}

fn scoped(server: &Arc<Server>) -> Router {
    Router::new()
        .route(
            "/items",
            get(|| async { "listed" })
                .layer(Require::scope(server.clone(), "read".parse().unwrap())),
        )
        .route(
            "/items",
            post(|| async { "created" })
                .layer(Require::scope(server.clone(), "write".parse().unwrap())),
        )
        .layer(Protect::new(server.clone()))
}

#[test]
fn require_scope_enforces_a_different_scope_per_method_on_one_mount() {
    let (server, resolved) = server();
    let listed = send(
        scoped(&server),
        request(Method::GET, "/items", Some("read-token"))
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(resolved.load(Ordering::SeqCst), 1);

    let refused = send(
        scoped(&server),
        request(Method::POST, "/items", Some("read-token"))
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&refused), "insufficient_scope");
    assert_eq!(
        refused.challenge.as_deref(),
        Some(
            "Bearer realm=\"api\", error=\"insufficient_scope\", error_description=\"insufficient scope\", scope=\"write\""
        )
    );

    let created = send(
        scoped(&server),
        request(Method::POST, "/items", Some("write-token"))
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(created.status, StatusCode::OK);
    assert_eq!(created.body, "created");
    assert_eq!(resolved.load(Ordering::SeqCst), 3);
}

fn editors(server: &Arc<Server>) -> Router {
    let mut conditions = RequireConditions::default();
    conditions.scope = Some("read".parse().unwrap());
    conditions.permission = vec!["posts:write".to_owned()];
    Router::new()
        .route(
            "/posts",
            post(|| async { "posted" }).layer(Require::conditions(server.clone(), conditions)),
        )
        .layer(Protect::new(server.clone()))
}

#[test]
fn require_conditions_passes_when_every_condition_holds() {
    let (server, _) = server();
    let answer = send(
        editors(&server),
        request(Method::POST, "/posts", Some("editor-token"))
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.body, "posted");
}

#[test]
fn require_conditions_answers_a_missing_permission_with_insufficient_permissions() {
    let (server, _) = server();
    let answer = send(
        editors(&server),
        request(Method::POST, "/posts", Some("read-token"))
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&answer), "insufficient_permissions");
}

#[test]
fn require_and_the_extractor_answer_500_outside_a_protect_layer() {
    let (server, _) = server();
    let unprotected = Router::new()
        .route(
            "/items",
            get(|| async { "listed" }).layer(Require::scope(server, "read".parse().unwrap())),
        )
        .route("/me", get(me));
    for path in ["/items", "/me"] {
        let answer = send(
            unprotected.clone(),
            request(Method::GET, path, Some("read-token"))
                .body(Body::empty())
                .unwrap(),
        );
        assert_eq!(answer.status, StatusCode::INTERNAL_SERVER_ERROR, "{path}");
        assert_eq!(answer.body, "the route is not behind a Protect layer");
    }
}

#[test]
fn require_scope_and_conditions_honor_the_servers_scope_predicate() {
    let (server, _) = server();
    let server = Arc::new(
        Arc::try_unwrap(server)
            .unwrap_or_else(|_| unreachable!())
            .with_scope_predicate(|granted, required| {
                required.tokens().all(|token| {
                    granted.contains(token)
                        || token
                            .split_once(':')
                            .is_some_and(|(parent, _)| granted.contains(parent))
                })
            }),
    );
    let mut conditions = RequireConditions::default();
    conditions.scope = Some("read:posts".parse().unwrap());
    let app = Router::new()
        .route(
            "/items",
            get(|| async { "listed" }).layer(Require::scope(
                server.clone(),
                "read:items".parse().unwrap(),
            )),
        )
        .route(
            "/posts",
            get(|| async { "posts" }).layer(Require::conditions(server.clone(), conditions)),
        )
        .route(
            "/admin",
            get(|| async { "admin" }).layer(Require::scope(
                server.clone(),
                "admin:items".parse().unwrap(),
            )),
        )
        .layer(Protect::new(server.clone()));
    for (path, status) in [
        ("/items", StatusCode::OK),
        ("/posts", StatusCode::OK),
        ("/admin", StatusCode::FORBIDDEN),
    ] {
        let answer = send(
            app.clone(),
            request(Method::GET, path, Some("read-token"))
                .body(Body::empty())
                .unwrap(),
        );
        assert_eq!(answer.status, status, "{path}");
    }
}

#[test]
fn answers_refusals_as_problem_details_when_the_server_says_so() {
    let (server, _) = server();
    let server = Arc::new(
        Arc::try_unwrap(server)
            .unwrap()
            .with_error_format(udibo_oauth2::error::ErrorFormat::ProblemDetails),
    );
    let router = Router::new()
        .route("/me", get(me))
        .layer(Require::scope(server.clone(), "write".parse().unwrap()))
        .layer(Protect::new(server.clone()));
    let response = block_on(
        router.clone().oneshot(
            request(Method::GET, "/me", Some("forged"))
                .body(Body::empty())
                .unwrap(),
        ),
    )
    .unwrap();
    assert_eq!(
        response.headers()[http::header::CONTENT_TYPE],
        "application/problem+json"
    );
    let unknown = send(
        router.clone(),
        request(Method::GET, "/me", Some("forged"))
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(unknown.status, StatusCode::UNAUTHORIZED);
    let body: Value = serde_json::from_str(&unknown.body).unwrap();
    assert_eq!(body["error"], "invalid_token");
    assert_eq!(body["status"], 401);
    assert_eq!(body["title"], "Invalid Token");
    assert!(body.get("error_description").is_none());
    assert!(
        unknown
            .challenge
            .unwrap()
            .contains("error=\"invalid_token\"")
    );

    let short = send(
        router,
        request(Method::GET, "/me", Some("read-token"))
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(short.status, StatusCode::FORBIDDEN);
    let body: Value = serde_json::from_str(&short.body).unwrap();
    assert_eq!(body["error"], "insufficient_scope");
    assert_eq!(body["status"], 403);
    assert!(short.challenge.unwrap().contains("scope=\"write\""));
}

#[test]
fn answers_a_failing_token_reader_with_500_and_none_of_its_error_text() {
    let (server, _) = server();
    let answer = send(
        app(&server),
        request(Method::GET, "/me", Some("store-down-token"))
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(answer.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(error_code(&answer), "server_error");
    assert!(!answer.body.contains("hunter2"), "{}", answer.body);
    assert!(
        !answer
            .challenge
            .as_deref()
            .unwrap_or_default()
            .contains("hunter2")
    );
}
