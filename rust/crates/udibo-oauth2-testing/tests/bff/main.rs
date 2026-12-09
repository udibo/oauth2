//! `Bff` against an embedded `AuthorizationServer`: the cases of
//! `typescript/src/adapters/hono/bff/bff.test.ts`. [`App`] mounts the
//! routes and `attach_token` with the axum adapter
//! (`udibo_oauth2_axum::bff::BffRoutes`); cases that test TypeScript-only
//! option checks are left out, as `rust/PORTING.md` records.
#![cfg(feature = "bff")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    dead_code,
    unreachable_pub,
    reason = "test helpers fail by panicking; each module uses part of the harness"
)]

mod adapter;
mod attach_token;
mod auth_time;
mod backchannel;
mod cookie_defaults;
mod csrf;
mod existing_session;
mod extra_params;
mod instances;
mod issuer;
mod login_callback;
mod login_continuation;
mod login_state;
mod logout_and_paths;
mod protect;
mod proxy;
mod refresh_failures;
mod rp_logout;
mod session_cookie_size;
mod session_lifetime;
mod session_reads;
mod stale_cookie;
mod store_configuration;

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, HOST, LOCATION, SET_COOKIE};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use serde_json::Value;
use udibo_oauth2::authorization::grants::{AuthorizationCodeGrant, RefreshTokenGrant};
use udibo_oauth2::authorization::{
    AuthenticateUser, Authenticated, Authentication, AuthorizationServer, AuthorizeAuthentication,
};
use udibo_oauth2::bff::BffCookieOptions;
use udibo_oauth2::bff::{
    AuthRequestStorageFactory, BackchannelLogoutStore, Bff, BffBuilder, CsrfOptions,
    MemoryAuthRequestStorageFactory, MemorySessionStore, RefreshLockStore, SessionData,
    SessionStore, Spawn,
};
use udibo_oauth2::client::{AuthorizationServerEndpoints, DirectClient, DirectClientOptions};
use udibo_oauth2::clock::Clock;
use udibo_oauth2::crypto::{PrivateKey, PublicKeyAlgorithm};
use udibo_oauth2::error::{OAuth2Error, ServiceError};
use udibo_oauth2::models::GrantType;
use udibo_oauth2::models::{AuthenticationContext, Client, User};
use udibo_oauth2::services::{DefaultTokenPolicy, Resolver, StaticResolver, async_trait};
use udibo_oauth2::transport::{HttpClient, HttpError, HttpLimits};
use udibo_oauth2::{OAuth2Types, Request, Response};
use udibo_oauth2_axum::bff::BffRoutes;
use udibo_oauth2_testing::{
    MemoryAuthorizationCodeService, MemoryClientService, MemoryContext, MemoryTokenStore,
    MemoryUserService,
};
use url::Url;

pub(crate) const ISSUER: &str = "http://localhost";
pub(crate) const TOKEN_URL: &str = "http://localhost/token";
pub(crate) const AUTHORIZE_URL: &str = "http://localhost/authorize";
pub(crate) const REVOKE_URL: &str = "http://localhost/revoke";
pub(crate) const JWKS_URL: &str = "http://localhost/jwks";

fn test_signing_key() -> &'static PrivateKey {
    static KEY: std::sync::OnceLock<PrivateKey> = std::sync::OnceLock::new();
    KEY.get_or_init(|| PrivateKey::generate(PublicKeyAlgorithm::Es256).unwrap())
}

/// Fixed keys holding only the key [`sign_id_token`] signs with.
pub(crate) fn test_id_token_keys() -> Arc<udibo_oauth2::client::IdTokenKeySet> {
    let jwk = Value::Object(test_signing_key().public_jwk());
    Arc::new(
        udibo_oauth2::client::IdTokenKeySet::from_jwks(&serde_json::json!({ "keys": [jwk] }))
            .unwrap(),
    )
}

/// `claims` as an ES256 ID token signed by a key the embedded JWKS lists.
pub(crate) fn sign_id_token(claims: &Value) -> String {
    let input = format!(
        "{}.{}",
        base64url(br#"{"alg":"ES256"}"#),
        base64url(claims.to_string().as_bytes())
    );
    let signature = test_signing_key().sign(input.as_bytes()).unwrap();
    format!("{input}.{}", base64url(&signature))
}
pub(crate) const REDIRECT_URI: &str = "http://localhost/auth/callback";
pub(crate) const CLIENT_ID: &str = "bff-client";
pub(crate) const CLIENT_SECRET: &str = "shh";
pub(crate) const SESSION: &str = "oauth2_session";

/// What `DirectClient` puts on every authorize URL for the fixture, sorted.
pub(crate) const BASE_AUTHORIZE_PARAMS: [&str; 6] = [
    "client_id",
    "code_challenge",
    "code_challenge_method",
    "redirect_uri",
    "response_type",
    "state",
];

/// Restated rather than imported, so shrinking the list the BFF enforces
/// cannot also shrink what these tests demand of it.
pub(crate) const RESERVED_AUTHORIZE_PARAMS: [&str; 10] = [
    "response_type",
    "client_id",
    "redirect_uri",
    "state",
    "code_challenge",
    "code_challenge_method",
    "response_mode",
    "nonce",
    "request",
    "request_uri",
];

#[derive(Clone, Debug)]
pub(crate) struct TestClient {
    pub(crate) id: String,
    pub(crate) grants: Vec<GrantType>,
    pub(crate) redirect_uris: Vec<String>,
}

impl Client for TestClient {
    fn id(&self) -> &str {
        &self.id
    }

    fn grants(&self) -> &[GrantType] {
        &self.grants
    }

    fn redirect_uris(&self) -> &[String] {
        &self.redirect_uris
    }
}

pub(crate) fn test_client() -> TestClient {
    TestClient {
        id: CLIENT_ID.to_owned(),
        grants: vec![GrantType::AuthorizationCode, GrantType::RefreshToken],
        redirect_uris: vec![REDIRECT_URI.to_owned()],
    }
}

#[derive(Clone, Debug)]
pub(crate) struct TestUser {
    pub(crate) id: String,
    pub(crate) username: String,
}

impl User for TestUser {
    fn id(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.id)
    }

    fn username(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed(&self.username))
    }
}

pub(crate) fn test_user() -> TestUser {
    TestUser {
        id: "user-1".to_owned(),
        username: "demo".to_owned(),
    }
}

#[derive(Clone, Debug)]
pub(crate) struct TestApp;

impl OAuth2Types for TestApp {
    type Client = TestClient;
    type User = TestUser;
}

pub(crate) type Context = Arc<MemoryContext<TestApp>>;
pub(crate) type Server = AuthorizationServer<TestApp, StaticResolver<MemoryContext<TestApp>>>;

/// Rewrites what the token endpoint answers, in place of a spy on the
/// client's exchange methods.
pub(crate) type TokenTamper = Arc<dyn Fn(&str, &mut Value) + Send + Sync>;

/// Answers the token endpoint in the server's place, given the
/// `grant_type`; `None` lets the server answer.
pub(crate) type CannedTokens = Arc<dyn Fn(&str) -> Option<(StatusCode, Value)> + Send + Sync>;

/// The endpoints of an embedded server, whatever its resolver.
#[async_trait]
pub(crate) trait Endpoints: Send + Sync {
    async fn token(&self, request: &Request) -> Response;
    async fn revoke(&self, request: &Request) -> Response;
    async fn metadata(&self, request: &Request) -> Response;
    async fn jwks(&self, request: &Request) -> Response;
    async fn authorize(&self, request: &Request, signed_in: &SignedIn) -> Response;
}

#[async_trait]
impl<R> Endpoints for AuthorizationServer<TestApp, R>
where
    R: Resolver<TestApp, Context = Context> + 'static,
{
    async fn token(&self, request: &Request) -> Response {
        self.handle_token_request(request).await
    }

    async fn revoke(&self, request: &Request) -> Response {
        self.handle_revocation_request(request).await
    }

    async fn metadata(&self, request: &Request) -> Response {
        self.handle_metadata_request(request).await
    }

    async fn jwks(&self, request: &Request) -> Response {
        self.handle_jwks_request(request).await
    }

    async fn authorize(&self, request: &Request, signed_in: &SignedIn) -> Response {
        self.handle_authorize_request(request, signed_in, None)
            .await
    }
}

/// Signs in at `server` and answers its redirect to the callback.
pub(crate) fn authorize_at(
    server: &dyn Endpoints,
    authorize_url: &str,
    signed_in: SignedIn,
) -> String {
    let request = http::Request::builder()
        .uri(authorize_url)
        .body(Bytes::new())
        .unwrap();
    let response = futures_executor::block_on(server.authorize(&request, &signed_in));
    assert_eq!(response.status(), StatusCode::FOUND, "{response:?}");
    header(&response, LOCATION).unwrap()
}

/// Sends each request to the embedded server's endpoint for its path.
pub(crate) struct Embedded {
    server: Arc<dyn Endpoints>,
    tamper: Mutex<Option<TokenTamper>>,
    canned: Mutex<Option<CannedTokens>>,
    calls: Mutex<HashMap<String, usize>>,
    bodies: Mutex<Vec<(String, String)>>,
}

impl Embedded {
    /// A transport of its own to `server`.
    pub(crate) fn over(server: Arc<dyn Endpoints>) -> Arc<Self> {
        Arc::new(Self {
            server,
            tamper: Mutex::new(None),
            canned: Mutex::new(None),
            calls: Mutex::new(HashMap::new()),
            bodies: Mutex::new(Vec::new()),
        })
    }

    /// How many requests reached `path`.
    pub(crate) fn calls(&self, path: &str) -> usize {
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(path)
            .copied()
            .unwrap_or(0)
    }

    /// The form bodies sent to `path`, oldest first.
    pub(crate) fn bodies(&self, path: &str) -> Vec<String> {
        self.bodies
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(sent_to, _)| sent_to == path)
            .map(|(_, body)| body.clone())
            .collect()
    }

    /// Answers token requests with `canned` where it has an answer.
    pub(crate) fn can_tokens(&self, canned: Option<CannedTokens>) {
        *self.canned.lock().unwrap_or_else(PoisonError::into_inner) = canned;
    }

    /// Rewrites token responses with `tamper`, given the `grant_type`.
    pub(crate) fn tamper_tokens(&self, tamper: Option<TokenTamper>) {
        *self.tamper.lock().unwrap_or_else(PoisonError::into_inner) = tamper;
    }
}

#[async_trait]
impl HttpClient for Embedded {
    async fn send(
        &self,
        request: http::Request<Bytes>,
        _limits: HttpLimits,
    ) -> Result<http::Response<Bytes>, HttpError> {
        let path = request.uri().path().to_owned();
        *self
            .calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(path.clone())
            .or_default() += 1;
        let body = String::from_utf8_lossy(request.body()).into_owned();
        self.bodies
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((path.clone(), body.clone()));
        let server = &self.server;
        Ok(match path.as_str() {
            "/token" => {
                let grant_type = url::form_urlencoded::parse(body.as_bytes())
                    .find(|(name, _)| name == "grant_type")
                    .map(|(_, value)| value.into_owned())
                    .unwrap_or_default();
                let canned = self
                    .canned
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                if let Some((status, body)) = canned.and_then(|canned| canned(&grant_type)) {
                    let mut response =
                        http::Response::new(Bytes::from(serde_json::to_vec(&body).unwrap()));
                    *response.status_mut() = status;
                    response
                        .headers_mut()
                        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
                    return Ok(response);
                }
                let response = server.token(&request).await;
                let tamper = self
                    .tamper
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                match tamper {
                    Some(tamper) if response.status() == StatusCode::OK => {
                        let (parts, bytes) = response.into_parts();
                        let mut json: Value = serde_json::from_slice(&bytes).unwrap();
                        tamper(&grant_type, &mut json);
                        http::Response::from_parts(
                            parts,
                            Bytes::from(serde_json::to_vec(&json).unwrap()),
                        )
                    }
                    _ => response,
                }
            }
            "/revoke" => server.revoke(&request).await,
            "/jwks" => {
                let (mut parts, bytes) = server.jwks(&request).await.into_parts();
                let mut keys = serde_json::from_slice::<Value>(&bytes)
                    .ok()
                    .and_then(|jwks| jwks.get("keys").and_then(Value::as_array).cloned())
                    .unwrap_or_default();
                keys.push(Value::Object(test_signing_key().public_jwk()));
                parts.status = StatusCode::OK;
                let jwks = serde_json::json!({ "keys": keys });
                http::Response::from_parts(parts, Bytes::from(serde_json::to_vec(&jwks).unwrap()))
            }
            "/.well-known/oauth-authorization-server" | "/.well-known/openid-configuration" => {
                server.metadata(&request).await
            }
            _ => {
                let mut response = http::Response::new(Bytes::from_static(b"Not Found"));
                *response.status_mut() = StatusCode::NOT_FOUND;
                response
            }
        })
    }
}

/// Signs `test_user()` in, with `auth_time` when set.
#[derive(Clone, Copy, Default)]
pub(crate) struct SignedIn {
    pub(crate) auth_time: Option<u64>,
    pub(crate) reauthenticated: bool,
}

#[async_trait]
impl AuthenticateUser<TestApp, Context> for SignedIn {
    async fn authenticate(
        &self,
        _request: &Request,
        _context: &Context,
        _authentication: &AuthorizeAuthentication<'_, TestApp>,
    ) -> Result<Authentication<TestApp>, ServiceError> {
        let mut authenticated = Authenticated::new(test_user());
        authenticated.reauthenticated = self.reauthenticated;
        if let Some(auth_time) = self.auth_time {
            authenticated.authentication_context = Some(AuthenticationContext {
                auth_time: Some(auth_time),
                ..AuthenticationContext::default()
            });
        }
        Ok(Authentication::Authenticated(authenticated))
    }
}

pub(crate) fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A settable clock, for the fixture's server and for BFFs that take one.
#[derive(Debug)]
pub(crate) struct TestClock(Mutex<SystemTime>);

impl TestClock {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new(SystemTime::now())))
    }

    pub(crate) fn advance(&self, by: Duration) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) += by;
    }

    pub(crate) fn set(&self, to: SystemTime) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = to;
    }
}

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Runs each detached refresh on its own thread.
pub(crate) fn thread_spawn() -> Spawn {
    Arc::new(|future| {
        std::thread::spawn(move || futures_executor::block_on(future));
    })
}

pub(crate) struct Fixture {
    pub(crate) server: Arc<Server>,
    pub(crate) tokens: Arc<MemoryTokenStore<TestApp>>,
    pub(crate) clients: Arc<MemoryClientService<TestApp>>,
    pub(crate) users: Arc<MemoryUserService<TestApp>>,
    pub(crate) codes: Arc<MemoryAuthorizationCodeService<TestApp>>,
    pub(crate) http: Arc<Embedded>,
    pub(crate) client: Arc<DirectClient>,
}

pub(crate) fn fixture() -> Fixture {
    fixture_with(Duration::from_secs(3600))
}

/// A fixture whose server issues access tokens for `access_token_lifetime`.
pub(crate) fn fixture_with(access_token_lifetime: Duration) -> Fixture {
    fixture_with_refresh(access_token_lifetime, RefreshTokenGrant::new())
}

/// Like [`fixture_with`], refreshing with `refresh`.
pub(crate) fn fixture_with_refresh(
    access_token_lifetime: Duration,
    refresh: RefreshTokenGrant<TestApp, Context>,
) -> Fixture {
    let mut memory = MemoryContext::<TestApp>::new(Some(ISSUER));
    memory.policy =
        Arc::new(DefaultTokenPolicy::new().with_access_token_lifetime(access_token_lifetime));
    memory.users.add(test_user(), "password").unwrap();
    memory
        .clients
        .add(test_client(), Some(CLIENT_SECRET), Some("user-1"))
        .unwrap();
    let tokens = Arc::clone(&memory.tokens);
    let clients = Arc::clone(&memory.clients);
    let users = Arc::clone(&memory.users);
    let codes = Arc::clone(&memory.codes);
    let server = Arc::new(
        AuthorizationServer::builder(StaticResolver::new(memory))
            .authorization_code(AuthorizationCodeGrant::new())
            .refresh_token(refresh)
            .build()
            .unwrap(),
    );
    let http = Embedded::over(server.clone());
    let client = Arc::new(
        DirectClient::new(
            DirectClientOptions::new(CLIENT_ID, http.clone())
                .with_client_secret(CLIENT_SECRET)
                .with_redirect_uri(REDIRECT_URI)
                .with_allow_insecure_endpoints(true)
                .with_expected_issuer(crate::ISSUER)
                .with_endpoints(
                    AuthorizationServerEndpoints::new()
                        .with_jwks(crate::JWKS_URL)
                        .with_authorization(AUTHORIZE_URL)
                        .with_token(TOKEN_URL)
                        .with_revocation(REVOKE_URL),
                ),
        )
        .unwrap(),
    );
    Fixture {
        server,
        tokens,
        clients,
        users,
        codes,
        http,
        client,
    }
}

impl Fixture {
    /// A builder like the TypeScript `makeBff`: memory stores, `/home`,
    /// insecure cookies and CSRF off.
    pub(crate) fn bff(&self) -> BffBuilder {
        self.setup(Setup::default())
    }

    /// Like [`Fixture::bff`] with CSRF on, the default.
    pub(crate) fn csrf_bff(&self) -> BffBuilder {
        self.setup(Setup {
            csrf: true,
            ..Setup::default()
        })
    }

    /// Like [`Fixture::bff`] over `store`.
    pub(crate) fn bff_with_store(&self, store: Arc<dyn SessionStore>) -> BffBuilder {
        self.setup(Setup {
            store: Some(store),
            ..Setup::default()
        })
    }

    pub(crate) fn setup(&self, setup: Setup) -> BffBuilder {
        let builder = Bff::builder(
            setup.client.unwrap_or_else(|| Arc::clone(&self.client)),
            setup
                .store
                .unwrap_or_else(|| Arc::new(MemorySessionStore::new())),
            setup
                .auth_requests
                .unwrap_or_else(|| Arc::new(MemoryAuthRequestStorageFactory::new())),
        )
        .spawn(thread_spawn())
        .default_return_to("/home")
        .cookie(insecure_cookie());
        if setup.csrf {
            builder
        } else {
            builder.csrf(CsrfOptions::disabled())
        }
    }

    /// A client of its own whose token responses carry `id_token` in place
    /// of the server's, when it is set.
    pub(crate) fn id_token_client(&self, id_token: Option<String>) -> Arc<DirectClient> {
        let http = Embedded::over(self.server.clone());
        if let Some(id_token) = id_token {
            http.tamper_tokens(Some(Arc::new(move |_, body| {
                body["id_token"] = Value::from(id_token.clone());
            })));
        }
        Arc::new(
            DirectClient::new(
                DirectClientOptions::new(CLIENT_ID, http)
                    .with_client_secret(CLIENT_SECRET)
                    .with_redirect_uri(REDIRECT_URI)
                    .with_allow_insecure_endpoints(true)
                    .with_expected_issuer(ISSUER)
                    .with_endpoints(
                        AuthorizationServerEndpoints::new()
                            .with_authorization(AUTHORIZE_URL)
                            .with_token(TOKEN_URL)
                            .with_jwks(JWKS_URL),
                    ),
            )
            .unwrap(),
        )
    }

    /// A client registered on `https://app.example`, for a BFF behind a
    /// TLS-terminating proxy that hands it plain `http://app.example`
    /// requests.
    pub(crate) fn proxied_client(&self, redirect_uri: Option<&str>) -> Arc<DirectClient> {
        let mut options = DirectClientOptions::new(CLIENT_ID, self.http.clone())
            .with_client_secret(CLIENT_SECRET)
            .with_allow_insecure_endpoints(true)
            .with_expected_issuer(crate::ISSUER)
            .with_endpoints(
                AuthorizationServerEndpoints::new()
                    .with_jwks(crate::JWKS_URL)
                    .with_authorization(AUTHORIZE_URL)
                    .with_token(TOKEN_URL)
                    .with_revocation(REVOKE_URL)
                    .with_end_session("https://idp.example/end_session"),
            );
        if let Some(redirect_uri) = redirect_uri {
            options = options.with_redirect_uri(redirect_uri);
        }
        Arc::new(DirectClient::new(options).unwrap())
    }

    /// Signs the user in at the embedded server and answers its redirect to
    /// the callback.
    pub(crate) fn authorize(&self, authorize_url: &str) -> String {
        self.authorize_as(authorize_url, SignedIn::default())
    }

    /// Like [`Fixture::authorize`], signing in as `signed_in` says.
    pub(crate) fn authorize_as(&self, authorize_url: &str, signed_in: SignedIn) -> String {
        authorize_at(self.server.as_ref(), authorize_url, signed_in)
    }
}

/// What a test changes from the default BFF.
#[derive(Default)]
pub(crate) struct Setup {
    pub(crate) client: Option<Arc<DirectClient>>,
    pub(crate) store: Option<Arc<dyn SessionStore>>,
    pub(crate) auth_requests: Option<Arc<dyn AuthRequestStorageFactory>>,
    pub(crate) csrf: bool,
}

pub(crate) fn insecure_cookie() -> BffCookieOptions {
    let mut cookie = BffCookieOptions::default();
    cookie.cookie.secure = Some(false);
    cookie
}

/// The adapter stand-in: mounts the BFF's routes at its paths, guards
/// `/api/*` with `attach_token`, and answers 500 for a handler's error.
pub(crate) struct App {
    pub(crate) bff: Bff,
    /// Errors the handlers returned, as the adapter's error hook sees them.
    pub(crate) errors: Arc<Mutex<Vec<OAuth2Error>>>,
    /// Requests the `/api/*` route received after `attach_token`.
    pub(crate) api_calls: Arc<AtomicUsize>,
    router: axum::Router,
}

impl App {
    /// `bff`'s routes mounted by the axum adapter, with an `/api/*` route
    /// behind its `attach_token` middleware that echoes the
    /// `Authorization` header it received.
    pub(crate) fn new(bff: Bff) -> Self {
        let errors = Arc::new(Mutex::new(Vec::new()));
        let api_calls = Arc::new(AtomicUsize::new(0));
        let seen = errors.clone();
        let routes = BffRoutes::new(bff.clone()).on_error(move |error| {
            seen.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(error.clone());
        });
        let calls = api_calls.clone();
        let api = axum::Router::new()
            .route(
                "/api/{*rest}",
                axum::routing::any(move |request: axum::extract::Request| {
                    let calls = calls.clone();
                    async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        request
                            .headers()
                            .get(AUTHORIZATION)
                            .and_then(|value| value.to_str().ok())
                            .unwrap_or("")
                            .to_owned()
                    }
                }),
            )
            .layer(axum::middleware::from_fn(routes.attach_token()));
        let router = routes.mount(api);
        Self {
            bff,
            errors,
            api_calls,
            router,
        }
    }

    pub(crate) fn api_calls(&self) -> usize {
        self.api_calls.load(Ordering::SeqCst)
    }

    pub(crate) fn errors(&self) -> Vec<OAuth2Error> {
        self.errors
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn get(&self, target: &str) -> Response {
        self.send(Req::get(target))
    }

    pub(crate) fn send(&self, request: Req) -> Response {
        futures_executor::block_on(self.handle(request.build()))
    }

    pub(crate) async fn handle(&self, request: Request) -> Response {
        self.handle_body(request.map(axum::body::Body::from)).await
    }

    /// Like [`App::handle`] with a body of the caller's making.
    pub(crate) async fn handle_body(&self, request: http::Request<axum::body::Body>) -> Response {
        use http_body_util::BodyExt as _;
        use tower::ServiceExt as _;
        let response = self
            .router
            .clone()
            .oneshot(request)
            .await
            .unwrap_or_else(|never| match never {});
        let (parts, body) = response.into_parts();
        let body = body.collect().await.unwrap().to_bytes();
        Response::from_parts(parts, body)
    }
}

pub(crate) fn text(status: StatusCode, body: &str) -> Response {
    let mut response = Response::new(Bytes::from(body.to_owned()));
    *response.status_mut() = status;
    response
}

/// A request as Hono's `app.request` builds one: an absolute
/// `http://localhost` URL unless the target is absolute.
pub(crate) struct Req {
    method: Method,
    target: String,
    headers: HeaderMap,
    body: Bytes,
}

impl Req {
    pub(crate) fn get(target: &str) -> Self {
        Self::new(Method::GET, target)
    }

    pub(crate) fn post(target: &str) -> Self {
        Self::new(Method::POST, target)
    }

    pub(crate) fn new(method: Method, target: &str) -> Self {
        Self {
            method,
            target: target.to_owned(),
            headers: HeaderMap::new(),
            body: Bytes::new(),
        }
    }

    pub(crate) fn method(mut self, method: Method) -> Self {
        self.method = method;
        self
    }

    pub(crate) fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.append(
            HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_str(value).unwrap(),
        );
        self
    }

    /// Adds `pairs` to the `Cookie` header, after any it already has.
    pub(crate) fn cookies<S: AsRef<str>>(mut self, pairs: &[S]) -> Self {
        let mut all: Vec<String> = self
            .headers
            .get(COOKIE)
            .map(|value| vec![value.to_str().unwrap().to_owned()])
            .unwrap_or_default();
        all.extend(pairs.iter().map(|pair| pair.as_ref().to_owned()));
        if all.is_empty() {
            return self;
        }
        self.headers
            .insert(COOKIE, HeaderValue::from_str(&all.join("; ")).unwrap());
        self
    }

    pub(crate) fn cookie(self, pair: &str) -> Self {
        self.cookies(&[pair])
    }

    pub(crate) fn form(mut self, body: &str) -> Self {
        self.headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        self.body = Bytes::from(body.to_owned());
        self
    }

    pub(crate) fn body(mut self, body: impl Into<Bytes>) -> Self {
        self.body = body.into();
        self
    }

    pub(crate) fn build(self) -> Request {
        let uri = if self.target.starts_with('/') {
            format!("{ISSUER}{}", self.target)
        } else {
            self.target
        };
        let mut request = http::Request::builder()
            .method(self.method)
            .uri(uri.as_str())
            .body(self.body)
            .unwrap();
        if !self.headers.contains_key(HOST)
            && let Ok(url) = Url::parse(&uri)
            && let Some(host) = url.host_str()
        {
            let host = match url.port() {
                Some(port) => format!("{host}:{port}"),
                None => host.to_owned(),
            };
            request
                .headers_mut()
                .insert(HOST, HeaderValue::from_str(&host).unwrap());
        }
        for (name, value) in &self.headers {
            request.headers_mut().append(name, value.clone());
        }
        request
    }
}

pub(crate) fn header(response: &Response, name: HeaderName) -> Option<String> {
    response
        .headers()
        .get(name)
        .map(|value| value.to_str().unwrap().to_owned())
}

pub(crate) fn set_cookies(response: &Response) -> Vec<String> {
    response
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .map(|value| value.to_str().unwrap().to_owned())
        .collect()
}

/// The value of the first `Set-Cookie` for `name`, as the TypeScript
/// `cookieValue` reads it (`None` when the value is empty).
pub(crate) fn cookie_value(response: &Response, name: &str) -> Option<String> {
    set_cookies(response).iter().find_map(|cookie| {
        let pair = cookie.split(';').next()?;
        let (key, value) = pair.split_once('=')?;
        (key == name && !value.is_empty()).then(|| value.to_owned())
    })
}

/// The `name=value` pairs a browser keeps from a response.
pub(crate) fn jar(response: &Response) -> Vec<String> {
    set_cookies(response)
        .iter()
        .map(|cookie| cookie.split(';').next().unwrap_or("").to_owned())
        .collect()
}

pub(crate) fn json(response: &Response) -> Value {
    serde_json::from_slice(response.body()).unwrap()
}

pub(crate) fn body_text(response: &Response) -> String {
    String::from_utf8_lossy(response.body()).into_owned()
}

pub(crate) fn query_param(url: &str, name: &str) -> Option<String> {
    Url::parse(url)
        .ok()?
        .query_pairs()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

pub(crate) struct Begun {
    pub(crate) callback_path: String,
    pub(crate) state: String,
    pub(crate) cookies: Vec<String>,
}

impl App {
    /// Drives login and the authorize redirect, stopping at the callback.
    pub(crate) fn begin_login(&self, fixture: &Fixture, login_path: &str) -> Begun {
        let login = self.get(login_path);
        assert_eq!(login.status(), StatusCode::FOUND, "{login:?}");
        let callback = fixture.authorize(&header(&login, LOCATION).unwrap());
        Begun {
            state: query_param(&callback, "state").unwrap(),
            callback_path: callback.strip_prefix(ISSUER).unwrap().to_owned(),
            cookies: jar(&login),
        }
    }

    /// Drives the whole login flow and answers the callback response.
    pub(crate) fn complete_login(&self, fixture: &Fixture) -> Response {
        self.complete_login_with(fixture, "/auth/login", |request| request)
    }

    pub(crate) fn complete_login_with(
        &self,
        fixture: &Fixture,
        login_path: &str,
        edit: impl FnOnce(Req) -> Req,
    ) -> Response {
        let begun = self.begin_login(fixture, login_path);
        self.send(edit(Req::get(&begun.callback_path)).cookies(&begun.cookies))
    }

    /// A `Cookie` header for a session minted by the real login flow.
    pub(crate) fn login_cookie(&self, fixture: &Fixture) -> String {
        let callback = self.complete_login(fixture);
        let name = self.bff.cookie_name().to_owned();
        format!("{name}={}", cookie_value(&callback, &name).unwrap())
    }
}

/// Runs `future` to completion, for the async testing helpers.
pub(crate) fn run<F: std::future::Future>(future: F) -> F::Output {
    futures_executor::block_on(future)
}

/// Wraps a store to record what the BFF asked of it and to answer `create`
/// with a fixed value, in place of a spy.
pub(crate) struct SpyStore {
    pub(crate) inner: Arc<dyn SessionStore>,
    pub(crate) create_answer: Mutex<Option<String>>,
    pub(crate) destroyed: Mutex<Vec<String>>,
    pub(crate) creates: AtomicUsize,
    pub(crate) updates: AtomicUsize,
    pub(crate) reads: AtomicUsize,
}

impl SpyStore {
    pub(crate) fn new(inner: Arc<dyn SessionStore>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            create_answer: Mutex::new(None),
            destroyed: Mutex::new(Vec::new()),
            creates: AtomicUsize::new(0),
            updates: AtomicUsize::new(0),
            reads: AtomicUsize::new(0),
        })
    }

    pub(crate) fn answer_create(&self, value: &str) {
        *self
            .create_answer
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(value.to_owned());
    }

    pub(crate) fn destroyed(&self) -> Vec<String> {
        self.destroyed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

#[async_trait]
impl SessionStore for SpyStore {
    async fn create(&self, data: SessionData) -> Result<String, ServiceError> {
        self.creates.fetch_add(1, Ordering::SeqCst);
        let answer = self
            .create_answer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        match answer {
            Some(value) => Ok(value),
            None => self.inner.create(data).await,
        }
    }

    async fn read(&self, cookie_value: &str) -> Result<Option<SessionData>, ServiceError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.inner.read(cookie_value).await
    }

    async fn update(&self, cookie_value: &str, data: SessionData) -> Result<String, ServiceError> {
        self.updates.fetch_add(1, Ordering::SeqCst);
        self.inner.update(cookie_value, data).await
    }

    async fn destroy(&self, cookie_value: &str) -> Result<(), ServiceError> {
        self.destroyed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(cookie_value.to_owned());
        self.inner.destroy(cookie_value).await
    }

    fn max_age(&self) -> Option<Duration> {
        self.inner.max_age()
    }

    fn refresh_lock(&self) -> Option<&dyn RefreshLockStore> {
        self.inner.refresh_lock()
    }

    fn backchannel_logout(&self) -> Option<&dyn BackchannelLogoutStore> {
        self.inner.backchannel_logout()
    }

    fn keeps_session_in_cookie(&self) -> bool {
        self.inner.keeps_session_in_cookie()
    }
}

/// A signature algorithm's name and fixed signature length.
#[derive(Clone, Copy)]
pub(crate) struct Alg(pub(crate) &'static str, pub(crate) usize);

pub(crate) const ML_DSA_44: Alg = Alg("ML-DSA-44", 2420);
pub(crate) const ES256: Alg = Alg("ES256", 64);

pub(crate) fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len() * 4 / 3 + 3);
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, byte)| n | (u32::from(*byte) << (16 - 8 * i)));
        for i in 0..=chunk.len() {
            out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    out
}

fn random_bytes(len: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; len];
    udibo_oauth2::crypto::fill_random(&mut bytes);
    bytes
}

fn random_id() -> String {
    base64url(&random_bytes(16))
}

/// A JWT with realistic claims and a random signature of the algorithm's
/// fixed length, so its size matches one signed with it.
pub(crate) fn sized_jwt(alg: Alg, claims: &Value) -> String {
    let header = serde_json::json!({ "alg": alg.0, "typ": "JWT", "kid": "2026-12-signing" });
    format!(
        "{}.{}.{}",
        base64url(header.to_string().as_bytes()),
        base64url(claims.to_string().as_bytes()),
        base64url(&random_bytes(alg.1))
    )
}

/// An ES256 ID token from [`ISSUER`] that the embedded JWKS verifies,
/// padded with a `pad` claim to at least the length of `claims` signed with
/// `alg`, so the session holds as many bytes as it would then.
fn sized_id_token(alg: Alg, mut claims: Value) -> String {
    let target = sized_jwt(alg, &claims).len();
    claims["iss"] = Value::from(ISSUER);
    let header_length = base64url(br#"{"alg":"ES256"}"#).len();
    let mut pad = String::new();
    loop {
        claims["pad"] = Value::from(pad.clone());
        let length = header_length + 1 + base64url(claims.to_string().as_bytes()).len() + 1 + 86;
        if length >= target {
            return sign_id_token(&claims);
        }
        pad.push('p');
    }
}

pub(crate) struct SizedTokens {
    pub(crate) access_token: String,
    pub(crate) id_token: String,
}

pub(crate) fn sized_tokens(alg: Alg) -> SizedTokens {
    let iat = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    SizedTokens {
        access_token: sized_jwt(
            alg,
            &serde_json::json!({
                "iss": "https://auth.example.com",
                "sub": "9f1c2b7e-4d3a-4e8b-a6f0-2c5d8e1b3a79",
                "iat": iat,
                "exp": iat + 3600,
                "aud": "https://api.example.com",
                "client_id": CLIENT_ID,
                "scope": "openid profile email offline_access",
                "jti": random_id(),
            }),
        ),
        id_token: sized_id_token(
            alg,
            serde_json::json!({
                "iss": "https://auth.example.com",
                "sub": "9f1c2b7e-4d3a-4e8b-a6f0-2c5d8e1b3a79",
                "iat": iat,
                "exp": iat + 3600,
                "aud": CLIENT_ID,
                "auth_time": iat,
                "nonce": random_id(),
                "sid": random_id(),
                "email": "alex.rivera@example.com",
                "email_verified": true,
                "name": "Alex Rivera",
            }),
        ),
    }
}

impl Fixture {
    /// Swaps `tokens` into what the code exchange answers.
    pub(crate) fn issue_on_sign_in(&self, tokens: &SizedTokens) {
        let access = tokens.access_token.clone();
        let id = tokens.id_token.clone();
        self.http.tamper_tokens(Some(Arc::new(move |grant, body| {
            if grant == "authorization_code" {
                body["access_token"] = Value::from(access.clone());
                body["id_token"] = Value::from(id.clone());
            }
        })));
    }
}

/// The `WARN` and `ERROR` messages logged while `run` runs on this thread.
pub(crate) fn warnings_during<R>(run: impl FnOnce() -> R) -> (R, Vec<String>) {
    let messages = Arc::new(Mutex::new(Vec::new()));
    let result = tracing::subscriber::with_default(Warnings(Arc::clone(&messages)), run);
    let messages = messages
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    (result, messages)
}

struct Warnings(Arc<Mutex<Vec<String>>>);

struct Message(String);

impl tracing::field::Visit for Message {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0 = format!("{value:?}");
        }
    }
}

impl tracing::Subscriber for Warnings {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() <= tracing::Level::WARN
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut message = Message(String::new());
        event.record(&mut message);
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(message.0);
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

/// How [`LiveStore::update`] answers.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rotation {
    /// The same value, as a stateful store does.
    Keep,
    /// A new session holding the data, destroying the old.
    Rotate,
    /// The old value with 600 bytes appended.
    Lengthen,
}

/// A memory store that tracks which sessions are live and can fail.
pub(crate) struct LiveStore {
    inner: MemorySessionStore,
    live: Mutex<Vec<String>>,
    pub(crate) fail_create: std::sync::atomic::AtomicBool,
    pub(crate) fail_destroy: std::sync::atomic::AtomicBool,
    pub(crate) fail_read: std::sync::atomic::AtomicBool,
    pub(crate) reads: AtomicUsize,
    pub(crate) destroys: AtomicUsize,
    rotation: Rotation,
}

impl LiveStore {
    pub(crate) fn new() -> Arc<Self> {
        Self::rotating(Rotation::Keep)
    }

    pub(crate) fn rotating(rotation: Rotation) -> Arc<Self> {
        Arc::new(Self {
            inner: MemorySessionStore::new(),
            live: Mutex::new(Vec::new()),
            fail_create: std::sync::atomic::AtomicBool::new(false),
            fail_destroy: std::sync::atomic::AtomicBool::new(false),
            fail_read: std::sync::atomic::AtomicBool::new(false),
            reads: AtomicUsize::new(0),
            destroys: AtomicUsize::new(0),
            rotation,
        })
    }

    pub(crate) fn live(&self) -> Vec<String> {
        self.live
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn fail(flag: &std::sync::atomic::AtomicBool, on: bool) {
        flag.store(on, Ordering::SeqCst);
    }

    fn unavailable() -> std::io::Error {
        std::io::Error::other(STORE_MARKER)
    }
}

/// Error text a failing [`LiveStore`] returns, which must never reach a response.
pub(crate) const STORE_MARKER: &str = "db-host-7 password=hunter2";

#[async_trait]
impl SessionStore for LiveStore {
    async fn create(&self, data: SessionData) -> Result<String, ServiceError> {
        if self.fail_create.load(Ordering::SeqCst) {
            return Err(Self::unavailable().into());
        }
        let value = self.inner.create(data).await?;
        self.live
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(value.clone());
        Ok(value)
    }

    async fn read(&self, cookie_value: &str) -> Result<Option<SessionData>, ServiceError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        if self.fail_read.load(Ordering::SeqCst) {
            return Err(Self::unavailable().into());
        }
        self.inner.read(cookie_value).await
    }

    async fn update(&self, cookie_value: &str, data: SessionData) -> Result<String, ServiceError> {
        let kept = self.inner.update(cookie_value, data.clone()).await?;
        match self.rotation {
            Rotation::Keep => Ok(kept),
            Rotation::Rotate => {
                let rotated = self.create(data).await?;
                self.destroy(cookie_value).await?;
                Ok(rotated)
            }
            Rotation::Lengthen => Ok(format!("{cookie_value}{}", "x".repeat(600))),
        }
    }

    async fn destroy(&self, cookie_value: &str) -> Result<(), ServiceError> {
        self.destroys.fetch_add(1, Ordering::SeqCst);
        if self.fail_destroy.load(Ordering::SeqCst) {
            return Err(Self::unavailable().into());
        }
        self.inner.destroy(cookie_value).await?;
        self.live
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|live| live != cookie_value);
        Ok(())
    }

    fn max_age(&self) -> Option<Duration> {
        self.inner.max_age()
    }

    fn refresh_lock(&self) -> Option<&dyn RefreshLockStore> {
        // The inner store's lease writes past `update`, so a rotating store
        // refreshes unlocked.
        (self.rotation == Rotation::Keep)
            .then(|| self.inner.refresh_lock())
            .flatten()
    }

    fn backchannel_logout(&self) -> Option<&dyn BackchannelLogoutStore> {
        self.inner.backchannel_logout()
    }
}

/// Auth-request storage that keeps every record it was given.
pub(crate) struct RecordingStorage {
    inner: udibo_oauth2::client::MemoryAuthRequestStorage,
    pub(crate) records: Mutex<Vec<udibo_oauth2::client::AuthRequestRecord>>,
}

impl RecordingStorage {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: udibo_oauth2::client::MemoryAuthRequestStorage::new(),
            records: Mutex::new(Vec::new()),
        })
    }

    pub(crate) fn factory(self: &Arc<Self>) -> Arc<dyn AuthRequestStorageFactory> {
        let storage: Arc<dyn udibo_oauth2::client::AuthRequestStorage> = self.clone();
        Arc::new(storage)
    }

    pub(crate) fn replaced_sessions(&self) -> Vec<Option<String>> {
        self.records
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|record| {
                record
                    .replaces_session
                    .as_ref()
                    .map(|value| value.expose_secret().to_owned())
            })
            .collect()
    }
}

#[async_trait]
impl udibo_oauth2::client::AuthRequestStorage for RecordingStorage {
    async fn get(
        &self,
        state: &str,
    ) -> Result<Option<udibo_oauth2::client::AuthRequestRecord>, ServiceError> {
        self.inner.get(state).await
    }

    async fn set(
        &self,
        state: &str,
        value: udibo_oauth2::client::AuthRequestRecord,
    ) -> Result<(), ServiceError> {
        self.records
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(value.clone());
        self.inner.set(state, value).await
    }

    async fn take(
        &self,
        state: &str,
    ) -> Result<Option<udibo_oauth2::client::AuthRequestRecord>, ServiceError> {
        self.inner.take(state).await
    }

    async fn delete(&self, state: &str) -> Result<(), ServiceError> {
        self.inner.delete(state).await
    }

    async fn clear(&self) -> Result<(), ServiceError> {
        self.inner.clear().await
    }
}

/// Fails `resolve_user` while `down` is set, else passes the claims on.
#[derive(Default)]
pub(crate) struct Directory {
    pub(crate) down: std::sync::atomic::AtomicBool,
}

#[async_trait]
impl udibo_oauth2::bff::ResolveUser for Directory {
    async fn resolve_user(
        &self,
        _tokens: &udibo_oauth2::client::TokenBundle,
        claims: Option<udibo_oauth2::client::UserInfoClaims>,
    ) -> Result<Option<udibo_oauth2::client::UserInfoClaims>, ServiceError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(std::io::Error::other("directory unavailable: hunter2").into());
        }
        Ok(claims)
    }
}

/// Whether `/auth/session` answers signed in for the session `value`.
pub(crate) fn probe(app: &App, value: &str) -> bool {
    let response = app.send(Req::get("/auth/session").cookie(&format!("{SESSION}={value}")));
    json(&response)["isAuthenticated"] == true
}

/// The user the `/api/*` echo's bearer token was issued for.
pub(crate) fn bearer_user(fixture: &Fixture, response: &Response) -> Option<String> {
    let authorization = body_text(response);
    let token = authorization.strip_prefix("Bearer ")?;
    let token = run(udibo_oauth2::services::TokenReader::get_token(
        fixture.tokens.as_ref(),
        token,
    ))
    .ok()??;
    token.user.map(|user| user.id)
}
