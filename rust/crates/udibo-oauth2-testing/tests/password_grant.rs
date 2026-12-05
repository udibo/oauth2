//! The resource owner password credentials grant, through the authorization
//! server's token endpoint over the in-memory stores.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests fail by panicking"
)]

use std::borrow::Cow;
use std::sync::Arc;
use std::time::SystemTime;

use bytes::Bytes;
use futures_executor::block_on;
use http::StatusCode;
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::request::Parts;
use serde_json::Value;
use udibo_oauth2::authorization::grants::PasswordGrant;
use udibo_oauth2::authorization::signing_keys::{SigningKey, StaticSigningKeyProvider};
use udibo_oauth2::authorization::{AuthorizationServer, Endpoints, PasswordContext, ServerContext};
use udibo_oauth2::basic_auth::encode_basic_auth;
use udibo_oauth2::error::{ErrorCode, OAuth2Error, ServiceError};
use udibo_oauth2::models::GrantType;
use udibo_oauth2::models::{Client, SigningAlgorithm, User};
use udibo_oauth2::scope::BasicScope;
use udibo_oauth2::services::{
    ClientService, DefaultTokenPolicy, Resolver, ResourceContext, ScopeDecision, StaticResolver,
    TokenGenerator, TokenPolicy, UserService, async_trait,
};
use udibo_oauth2::{OAuth2Types, Request, Response};
use udibo_oauth2_testing::{MemoryContext, MemoryTokenStore};

const ISSUER: &str = "https://auth.example.com";

#[derive(Clone, Debug)]
struct TestClient;

impl Client for TestClient {
    fn id(&self) -> &str {
        "app"
    }

    fn grants(&self) -> &[GrantType] {
        static GRANTS: std::sync::OnceLock<Vec<GrantType>> = std::sync::OnceLock::new();
        GRANTS.get_or_init(|| vec![GrantType::Password])
    }
}

#[derive(Clone, Debug)]
struct TestUser;

impl User for TestUser {
    fn id(&self) -> Cow<'_, str> {
        Cow::Borrowed("user-1")
    }

    fn username(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed("ada"))
    }
}

#[derive(Clone, Debug)]
struct App;

impl OAuth2Types for App {
    type Client = TestClient;
    type User = TestUser;
    type Scope = BasicScope;
}

fn context() -> Arc<MemoryContext<App>> {
    let context = MemoryContext::<App>::new(Some(ISSUER));
    context
        .clients
        .add(TestClient, Some("secret"), None)
        .unwrap();
    context.users.add(TestUser, "correct horse").unwrap();
    Arc::new(context)
}

fn server(
    grant: PasswordGrant<App>,
) -> AuthorizationServer<App, StaticResolver<Arc<MemoryContext<App>>>> {
    AuthorizationServer::builder(StaticResolver::new(context()))
        .password(grant)
        .build()
        .unwrap()
}

fn token_request(form: &str) -> Request {
    http::Request::builder()
        .method("POST")
        .uri(format!("{ISSUER}/token"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(AUTHORIZATION, encode_basic_auth("app", "secret"))
        .body(Bytes::from(format!("grant_type=password&{form}")))
        .unwrap()
}

fn json(response: &Response) -> Value {
    serde_json::from_slice(response.body()).unwrap()
}

fn send<R: Resolver<App>>(server: &AuthorizationServer<App, R>, form: &str) -> Response
where
    R::Context: ServerContext<App>,
{
    block_on(server.handle_token_request(&token_request(form)))
}

fn error_of(response: &Response) -> (StatusCode, String, String) {
    let body = json(response);
    (
        response.status(),
        body["error"].as_str().unwrap().to_owned(),
        body["error_description"].as_str().unwrap().to_owned(),
    )
}

#[test]
fn issues_tokens_with_a_refresh_token_for_valid_credentials() {
    let server = server(PasswordGrant::new());
    let response = send(&server, "username=ada&password=correct+horse");
    assert_eq!(response.status(), StatusCode::OK, "{}", json(&response));
    let body = json(&response);
    assert_eq!(body["token_type"], "Bearer");
    assert!(body["access_token"].is_string());
    assert!(body["refresh_token"].is_string());
    assert!(body.get("scope").is_none());
}

#[test]
fn issues_the_requested_scope() {
    let server = server(PasswordGrant::new());
    let response = send(
        &server,
        "username=ada&password=correct+horse&scope=read+write",
    );
    assert_eq!(json(&response)["scope"], "read write");
}

#[test]
fn leaves_the_refresh_token_out_when_refresh_tokens_are_off() {
    let server = server(PasswordGrant::new().with_refresh_token(false));
    let response = send(&server, "username=ada&password=correct+horse");
    assert_eq!(response.status(), StatusCode::OK);
    assert!(json(&response).get("refresh_token").is_none());
}

#[test]
fn refuses_a_missing_or_empty_username_or_password_as_invalid_request() {
    let server = server(PasswordGrant::new());
    for (form, missing) in [
        ("password=correct+horse", "username"),
        ("username=&password=correct+horse", "username"),
        ("username=ada", "password"),
        ("username=ada&password=", "password"),
    ] {
        assert_eq!(
            error_of(&send(&server, form)),
            (
                StatusCode::BAD_REQUEST,
                "invalid_request".to_owned(),
                format!("{missing} parameter required")
            ),
            "{form}"
        );
    }
}

#[test]
fn refuses_an_unknown_user_or_a_wrong_password_as_invalid_grant() {
    let server = server(PasswordGrant::new());
    for form in [
        "username=grace&password=correct+horse",
        "username=ada&password=battery+staple",
    ] {
        assert_eq!(
            error_of(&send(&server, form)),
            (
                StatusCode::BAD_REQUEST,
                "invalid_grant".to_owned(),
                "user authentication failed".to_owned()
            ),
            "{form}"
        );
    }
}

#[test]
fn refuses_a_repeated_username_password_or_scope() {
    let server = server(PasswordGrant::new());
    for form in [
        "username=ada&username=ada&password=correct+horse",
        "username=ada&password=correct+horse&password=correct+horse",
        "username=ada&password=correct+horse&scope=a&scope=b",
    ] {
        let (status, error, _) = error_of(&send(&server, form));
        assert_eq!(
            (status, error.as_str()),
            (StatusCode::BAD_REQUEST, "invalid_request"),
            "{form}"
        );
    }
}

#[test]
fn advertises_the_password_grant_type() {
    let server = server(PasswordGrant::new());
    let metadata = server.metadata(&Arc::new(context())).unwrap();
    assert_eq!(
        metadata.grant_types_supported,
        Some(vec!["password".to_owned()])
    );
}

struct Refusing {
    inner: Arc<MemoryContext<App>>,
    error: fn() -> OAuth2Error,
}

#[async_trait]
impl UserService<App> for Refusing {
    async fn get(&self, _id: &str) -> Result<Option<TestUser>, ServiceError> {
        Ok(None)
    }

    async fn get_authenticated(
        &self,
        _username: &str,
        _password: &str,
    ) -> Result<Option<TestUser>, ServiceError> {
        Err((self.error)().into())
    }
}

impl ResourceContext<App> for Refusing {
    type TokenReader = MemoryTokenStore<App>;

    fn token_reader(&self) -> &Self::TokenReader {
        self.inner.token_reader()
    }
}

impl ServerContext<App> for Refusing {
    type TokenStore = MemoryTokenStore<App>;

    fn issuer(&self) -> Option<&str> {
        self.inner.issuer()
    }

    fn endpoints(&self) -> &Endpoints {
        self.inner.endpoints()
    }

    fn client_service(&self) -> &dyn ClientService<App> {
        self.inner.client_service()
    }

    fn token_store(&self) -> &Self::TokenStore {
        self.inner.token_store()
    }

    fn token_policy(&self) -> &dyn TokenPolicy<App> {
        self.inner.token_policy()
    }

    fn token_generator(&self) -> &dyn TokenGenerator<App> {
        self.inner.token_generator()
    }
}

impl PasswordContext<App> for Refusing {
    fn user_service(&self) -> &dyn UserService<App> {
        self
    }
}

struct Fixed(fn() -> OAuth2Error);

#[async_trait]
impl Resolver<App> for Fixed {
    type Context = Refusing;

    async fn resolve(&self, _request: &Parts) -> Result<Refusing, ServiceError> {
        Ok(Refusing {
            inner: context(),
            error: self.0,
        })
    }
}

fn refusing(error: fn() -> OAuth2Error) -> AuthorizationServer<App, Fixed> {
    AuthorizationServer::builder(Fixed(error))
        .password(PasswordGrant::new())
        .build()
        .unwrap()
}

#[test]
fn answers_an_oauth2_error_from_get_authenticated_as_its_own_code() {
    let server = refusing(|| OAuth2Error::new(ErrorCode::AccessDenied, "mfa required"));
    let response = send(&server, "username=ada&password=correct+horse");
    let (status, error, description) = error_of(&response);
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(error, "access_denied");
    assert_eq!(description, "mfa required");
}

#[test]
fn answers_an_unexpected_error_from_get_authenticated_as_server_error() {
    let server = refusing(|| OAuth2Error::unexpected(std::io::Error::other("database down")));
    let response = send(&server, "username=ada&password=correct+horse");
    let body = json(&response);
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(body["error"], "server_error");
    assert!(!body.to_string().contains("database down"));
}

#[test]
fn hands_get_authenticated_errors_back_unchanged_from_try_handle() {
    let server = refusing(|| OAuth2Error::new(ErrorCode::InvalidGrant, "account locked"));
    let error = block_on(
        server.try_handle_token_request(&token_request("username=ada&password=correct+horse")),
    )
    .unwrap_err();
    assert_eq!(error.code(), ErrorCode::InvalidGrant);
    assert_eq!(error.description(), Some("account locked"));
}

struct UsersOnly(DefaultTokenPolicy);

#[async_trait]
impl TokenPolicy<App> for UsersOnly {
    async fn accepted_scope(
        &self,
        _client: &TestClient,
        user: Option<&TestUser>,
        scope: Option<&BasicScope>,
    ) -> Result<ScopeDecision<BasicScope>, ServiceError> {
        let scope = scope.map(ToString::to_string);
        if scope.as_deref() == Some("audit") {
            std::fs::read("/nonexistent/policy-database-secret")?;
        }
        Ok(match (user, scope.as_deref()) {
            (None, _) | (_, Some("forbidden")) => ScopeDecision::Reject,
            _ => ScopeDecision::Accept,
        })
    }

    async fn access_token_expires_at(
        &self,
        client: &TestClient,
        user: Option<&TestUser>,
        scope: Option<&BasicScope>,
    ) -> Result<Option<SystemTime>, ServiceError> {
        TokenPolicy::<App>::access_token_expires_at(&self.0, client, user, scope).await
    }

    async fn refresh_token_expires_at(
        &self,
        client: &TestClient,
        user: &TestUser,
        scope: Option<&BasicScope>,
    ) -> Result<Option<SystemTime>, ServiceError> {
        TokenPolicy::<App>::refresh_token_expires_at(&self.0, client, user, scope).await
    }

    async fn refresh_token_family_expires_at(
        &self,
        client: &TestClient,
        user: Option<&TestUser>,
        family_created_at: SystemTime,
        scope: Option<&BasicScope>,
    ) -> Result<Option<SystemTime>, ServiceError> {
        TokenPolicy::<App>::refresh_token_family_expires_at(
            &self.0,
            client,
            user,
            family_created_at,
            scope,
        )
        .await
    }
}

#[test]
fn hands_the_authenticated_user_to_the_token_policy_and_answers_its_refusal_as_invalid_scope_and_its_failure_as_server_error()
 {
    let mut context = MemoryContext::<App>::new(Some(ISSUER));
    context
        .clients
        .add(TestClient, Some("secret"), None)
        .unwrap();
    context.users.add(TestUser, "correct horse").unwrap();
    context.policy = Arc::new(UsersOnly(DefaultTokenPolicy::new()));
    let server = AuthorizationServer::builder(StaticResolver::new(context))
        .password(PasswordGrant::new())
        .build()
        .unwrap();
    let accepted = send(&server, "username=ada&password=correct+horse&scope=read");
    assert_eq!(accepted.status(), StatusCode::OK, "{}", json(&accepted));
    let refused = send(
        &server,
        "username=ada&password=correct+horse&scope=forbidden",
    );
    assert_eq!(
        (refused.status(), json(&refused)["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalid_scope"))
    );
    let failed = send(&server, "username=ada&password=correct+horse&scope=audit");
    assert_eq!(
        (failed.status(), json(&failed)["error"].as_str()),
        (StatusCode::INTERNAL_SERVER_ERROR, Some("server_error"))
    );
    let text = String::from_utf8_lossy(failed.body()).into_owned();
    assert!(!text.contains("policy-database-secret"), "{text}");
}

#[test]
fn issues_an_id_token_for_the_openid_scope_when_signing_keys_are_set() {
    let keys = Arc::new(
        StaticSigningKeyProvider::new([SigningKey::generate(SigningAlgorithm::Es256).unwrap()])
            .unwrap(),
    );
    let server = AuthorizationServer::builder(StaticResolver::new(context()))
        .password(PasswordGrant::new())
        .signing_keys(keys)
        .build()
        .unwrap();
    let response = send(&server, "username=ada&password=correct+horse&scope=openid");
    assert_eq!(response.status(), StatusCode::OK, "{}", json(&response));
    let id_token = json(&response)["id_token"].as_str().unwrap().to_owned();
    let payload = id_token.split('.').nth(1).unwrap();
    let claims: Value =
        serde_json::from_slice(&udibo_oauth2::crypto::base64url_decode(payload).unwrap()).unwrap();
    assert_eq!(claims["sub"], "user-1");
}

struct RefusingUpstream;

#[async_trait]
impl udibo_oauth2::transport::HttpClient for RefusingUpstream {
    async fn send(
        &self,
        _request: http::Request<Bytes>,
        _limits: udibo_oauth2::transport::HttpLimits,
    ) -> Result<http::Response<Bytes>, udibo_oauth2::transport::HttpError> {
        Ok(http::Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header(
                http::header::WWW_AUTHENTICATE,
                "Basic realm=\"upstream-realm\"",
            )
            .header(CONTENT_TYPE, "application/json")
            .body(Bytes::from_static(
                br#"{"error":"invalid_client","error_description":"upstream secret detail"}"#,
            ))
            .unwrap())
    }
}

fn upstream_error() -> OAuth2Error {
    static ERROR: std::sync::OnceLock<OAuth2Error> = std::sync::OnceLock::new();
    ERROR
        .get_or_init(|| {
            let mut endpoints = udibo_oauth2::client::AuthorizationServerEndpoints::new();
            endpoints.introspection = Some("https://upstream.example.com/introspect".to_owned());
            let client = udibo_oauth2::client::DirectClient::new(
                udibo_oauth2::client::DirectClientOptions::new(
                    "upstream-app",
                    Arc::new(RefusingUpstream),
                )
                .with_client_secret("s")
                .with_endpoints(endpoints),
            )
            .unwrap();
            block_on(client.introspect("token", None)).unwrap_err()
        })
        .clone()
}

#[test]
fn answers_an_upstream_servers_oauth_error_as_server_error_without_relaying_it() {
    let upstream = upstream_error();
    assert!(upstream.is_upstream());
    assert_eq!(upstream.code(), ErrorCode::InvalidClient);
    let server = refusing(upstream_error);
    let response = send(&server, "username=ada&password=correct+horse");
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(json(&response)["error"], "server_error");
    let text = format!(
        "{:?}{}",
        response.headers(),
        String::from_utf8_lossy(response.body())
    );
    assert!(!text.contains("upstream"), "{text}");
}

fn upstream_client(secret: Option<&str>) -> udibo_oauth2::client::DirectClient {
    let mut endpoints = udibo_oauth2::client::AuthorizationServerEndpoints::new();
    endpoints.introspection = Some("https://upstream.example.com/introspect".to_owned());
    endpoints.token = Some("https://upstream.example.com/token".to_owned());
    let mut options =
        udibo_oauth2::client::DirectClientOptions::new("upstream-app", Arc::new(RefusingUpstream))
            .with_endpoints(endpoints);
    if let Some(secret) = secret {
        options = options.with_client_secret(secret);
    }
    udibo_oauth2::client::DirectClient::new(options).unwrap()
}

fn public_client_introspection_error() -> OAuth2Error {
    static ERROR: std::sync::OnceLock<OAuth2Error> = std::sync::OnceLock::new();
    ERROR
        .get_or_init(|| block_on(upstream_client(None).introspect("token", None)).unwrap_err())
        .clone()
}

fn callback_error() -> OAuth2Error {
    static ERROR: std::sync::OnceLock<OAuth2Error> = std::sync::OnceLock::new();
    ERROR
        .get_or_init(|| {
            block_on(upstream_client(None).handle_authorization_callback(
                "error=invalid_scope&error_description=upstream+says&state=s",
                &udibo_oauth2::client::VerifyIssuerOptions::new(),
            ))
            .unwrap_err()
        })
        .clone()
}

#[test]
fn answers_an_error_the_client_raised_itself_as_server_error_without_relaying_it() {
    for (raise, code) in [
        (
            public_client_introspection_error as fn() -> OAuth2Error,
            ErrorCode::UnauthorizedClient,
        ),
        (callback_error, ErrorCode::InvalidScope),
    ] {
        let raised = raise();
        assert!(raised.is_upstream());
        assert_eq!(raised.code(), code);
        let description = raised.description().unwrap().to_owned();
        let response = send(&refusing(raise), "username=ada&password=correct+horse");
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(json(&response)["error"], "server_error");
        let text = format!(
            "{:?}{}",
            response.headers(),
            String::from_utf8_lossy(response.body())
        );
        assert!(!text.contains(&description), "{text}");
        assert!(!text.contains("upstream"), "{text}");
    }
}
