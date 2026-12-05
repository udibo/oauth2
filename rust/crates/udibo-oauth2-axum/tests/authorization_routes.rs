//! The authorization server's axum routes, driven through `tower::ServiceExt`
//! over the in-memory context.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests fail by panicking"
)]

use std::borrow::Cow;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use futures_executor::block_on;
use http::header::{AUTHORIZATION, CONTENT_TYPE, HOST};
use http::{Method, StatusCode, Version};
use http_body_util::BodyExt as _;
use serde_json::Value;
use tower::ServiceExt as _;
use udibo_oauth2::authorization::grants::{
    AuthorizationCodeGrant, ClientCredentialsGrant, DeviceAuthorizationGrant,
};
use udibo_oauth2::authorization::{
    AuthenticateUser, Authentication, AuthorizationServer, AuthorizeAuthentication, Endpoint,
};
use udibo_oauth2::basic_auth::encode_basic_auth;
use udibo_oauth2::error::OAuth2Error;
use udibo_oauth2::models::{Client, User};
use udibo_oauth2::scope::BasicScope;
use udibo_oauth2::services::{StaticResolver, async_trait};
use udibo_oauth2::{OAuth2Types, Request, Response};
use udibo_oauth2_axum::authorization::AuthorizationRoutes;
use udibo_oauth2_testing::MemoryContext;

const ISSUER: &str = "https://auth.example.com/oauth2";
const REDIRECT: &str = "https://app.example.com/callback";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const MAX_BODY: usize = 256;

#[derive(Clone, Debug)]
struct TestClient;

impl Client for TestClient {
    fn id(&self) -> &str {
        "app"
    }

    fn grants(&self) -> &[String] {
        static GRANTS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
        GRANTS.get_or_init(|| {
            [
                "authorization_code",
                "client_credentials",
                "urn:ietf:params:oauth:grant-type:device_code",
            ]
            .map(str::to_owned)
            .to_vec()
        })
    }

    fn redirect_uris(&self) -> &[String] {
        static URIS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
        URIS.get_or_init(|| vec![REDIRECT.to_owned()])
    }
}

#[derive(Clone, Debug)]
struct TestUser;

impl User for TestUser {
    fn id(&self) -> Cow<'_, str> {
        Cow::Borrowed("user-1")
    }
}

#[derive(Clone, Debug)]
struct App;

impl OAuth2Types for App {
    type Client = TestClient;
    type User = TestUser;
    type Scope = BasicScope;
}

type Context = Arc<MemoryContext<App>>;
type Server = AuthorizationServer<App, StaticResolver<MemoryContext<App>>>;

/// A request extension a session layer would set.
#[derive(Clone, Debug)]
struct Session(&'static str);

/// Each request URI the sign-in hook saw, with the session it found.
type Seen = Arc<Mutex<Vec<(String, Option<&'static str>)>>>;

/// Answers the sign-in page and records the requests it saw.
#[derive(Clone, Default)]
struct SignIn(Seen);

#[async_trait]
impl AuthenticateUser<App, Context> for SignIn {
    async fn authenticate(
        &self,
        request: &Request,
        _context: &Context,
        _authentication: &AuthorizeAuthentication<'_, App>,
    ) -> Result<Authentication<App>, OAuth2Error> {
        let session = request
            .extensions()
            .get::<Session>()
            .map(|session| session.0);
        self.0
            .lock()
            .unwrap()
            .push((request.uri().to_string(), session));
        Ok(Authentication::Respond(Response::new(bytes::Bytes::from(
            "sign in",
        ))))
    }
}

fn server() -> Arc<Server> {
    let mut memory = MemoryContext::<App>::new(Some(ISSUER));
    memory.verification_uri = Some("https://auth.example.com/device".to_owned());
    memory
        .clients
        .add(TestClient, Some("secret"), None)
        .unwrap();
    Arc::new(
        AuthorizationServer::builder(StaticResolver::new(memory))
            .authorization_code(AuthorizationCodeGrant::new())
            .device_code(DeviceAuthorizationGrant::new())
            .client_credentials(ClientCredentialsGrant::new())
            .max_body_bytes(MAX_BODY)
            .build()
            .unwrap(),
    )
}

fn full(sign_in: &SignIn) -> AuthorizationRoutes<App, StaticResolver<MemoryContext<App>>> {
    AuthorizationRoutes::new(server())
        .with_authorize(sign_in.clone(), None)
        .with_device_authorization()
}

fn app(routes: &AuthorizationRoutes<App, StaticResolver<MemoryContext<App>>>) -> Router {
    Router::new().nest("/oauth2", routes.router())
}

fn send(app: Router, request: http::Request<Body>) -> (StatusCode, String) {
    let response = block_on(app.oneshot(request)).unwrap();
    let status = response.status();
    let body = block_on(response.into_body().collect()).unwrap().to_bytes();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

fn json(body: &str) -> Value {
    serde_json::from_str(body).unwrap()
}

fn post(path: &str) -> http::request::Builder {
    http::Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(HOST, "auth.example.com")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(AUTHORIZATION, encode_basic_auth("app", "secret"))
}

fn form(path: &str, body: &str) -> http::Request<Body> {
    post(path).body(Body::from(body.to_owned())).unwrap()
}

#[test]
fn serves_metadata_at_its_well_known_path_under_the_mount() {
    let (status, body) = send(
        app(&full(&SignIn::default())),
        http::Request::get("/oauth2/.well-known/oauth-authorization-server")
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(status, StatusCode::OK, "{body}");
    let metadata = json(&body);
    assert_eq!(metadata["issuer"], ISSUER);
    assert_eq!(metadata["token_endpoint"], format!("{ISSUER}/token"));
    assert_eq!(
        metadata["device_authorization_endpoint"],
        format!("{ISSUER}/device_authorization")
    );
}

#[test]
fn issues_a_token_at_the_token_endpoint() {
    let (status, body) = send(
        app(&full(&SignIn::default())),
        form("/oauth2/token", "grant_type=client_credentials"),
    );
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(json(&body)["token_type"], "Bearer");
}

#[test]
fn answers_405_for_a_method_the_endpoint_does_not_serve() {
    let (status, _) = send(
        app(&full(&SignIn::default())),
        http::Request::get("/oauth2/token")
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
}

#[test]
fn hands_the_authorize_hook_the_request_with_its_extensions() {
    let sign_in = SignIn::default();
    let uri = format!(
        "/oauth2/authorize?response_type=code&client_id=app&redirect_uri={REDIRECT}&code_challenge={CHALLENGE}&code_challenge_method=S256&state=xyz"
    );
    let mut request = http::Request::get(&uri).body(Body::empty()).unwrap();
    request.extensions_mut().insert(Session("session-1"));

    let (status, body) = send(app(&full(&sign_in)), request);

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, "sign in");
    assert_eq!(*sign_in.0.lock().unwrap(), [(uri, Some("session-1"))]);
}

#[test]
fn serves_the_device_authorization_endpoint() {
    let (status, body) = send(
        app(&full(&SignIn::default())),
        form("/oauth2/device_authorization", ""),
    );
    assert_eq!(status, StatusCode::OK, "{body}");
    let answer = json(&body);
    assert!(answer["device_code"].is_string());
    assert_eq!(
        answer["verification_uri"],
        "https://auth.example.com/device"
    );
}

#[test]
fn leaves_the_authorize_and_device_endpoints_unmounted_until_added() {
    let routes = AuthorizationRoutes::new(server());
    for path in ["/oauth2/authorize", "/oauth2/device_authorization"] {
        let (status, _) = send(app(&routes), form(path, ""));
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
    }
    assert!(routes.endpoint::<()>(Endpoint::Authorization).is_none());
    assert!(routes.endpoint::<()>(Endpoint::Token).is_some());
}

#[test]
fn mounts_one_endpoint_at_a_path_of_the_applications_choosing() {
    let routes = full(&SignIn::default());
    let app = Router::new().route("/custom/token", routes.endpoint(Endpoint::Token).unwrap());
    let (status, body) = send(app, form("/custom/token", "grant_type=client_credentials"));
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[test]
fn refuses_a_target_naming_another_host_than_the_host_header() {
    for (uri, host, version) in [
        (
            "http://other.example/oauth2/token",
            Some("auth.example.com"),
            Version::HTTP_11,
        ),
        (
            "http://auth.example.com/oauth2/token",
            None,
            Version::HTTP_11,
        ),
    ] {
        let mut request = http::Request::post(uri)
            .version(version)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(AUTHORIZATION, encode_basic_auth("app", "secret"));
        if let Some(host) = host {
            request = request.header(HOST, host);
        }
        let (status, body) = send(
            app(&full(&SignIn::default())),
            request
                .body(Body::from("grant_type=client_credentials"))
                .unwrap(),
        );
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}");
        assert_eq!(json(&body)["error"], "invalid_request", "{uri}");
    }
}

#[test]
fn accepts_a_matching_absolute_target_and_http_2_without_host() {
    for (uri, host, version) in [
        (
            "http://auth.example.com/oauth2/token",
            Some("AUTH.example.com:80"),
            Version::HTTP_11,
        ),
        (
            "https://auth.example.com/oauth2/token",
            None,
            Version::HTTP_2,
        ),
    ] {
        let mut request = http::Request::post(uri)
            .version(version)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(AUTHORIZATION, encode_basic_auth("app", "secret"));
        if let Some(host) = host {
            request = request.header(HOST, host);
        }
        let (status, body) = send(
            app(&full(&SignIn::default())),
            request
                .body(Body::from("grant_type=client_credentials"))
                .unwrap(),
        );
        assert_eq!(status, StatusCode::OK, "{uri}: {body}");
    }
}

#[test]
fn answers_413_for_a_body_over_the_servers_limit_without_reading_past_it() {
    let padding = "x".repeat(MAX_BODY);
    for body in [
        format!("grant_type=client_credentials&pad={padding}"),
        format!(
            "grant_type=client_credentials&pad={}",
            "x".repeat(MAX_BODY * 100)
        ),
    ] {
        let (status, answer) = send(app(&full(&SignIn::default())), form("/oauth2/token", &body));
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{answer}");
        assert_eq!(
            json(&answer)["error_description"],
            format!("request body exceeds {MAX_BODY} bytes")
        );
    }
    let at_limit = format!(
        "grant_type=client_credentials&pad={}",
        "x".repeat(MAX_BODY - "grant_type=client_credentials&pad=".len())
    );
    let (status, answer) = send(
        app(&full(&SignIn::default())),
        form("/oauth2/token", &at_limit),
    );
    assert_eq!(status, StatusCode::OK, "{answer}");
}
