//! [`DirectClient`], the OAuth 2.0 client that talks to the authorization
//! server itself and keeps the tokens it receives (RFC 6749, RFC 7636 PKCE,
//! RFC 8414 metadata, RFC 9207 `iss` and RFC 9449 DPoP).

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use futures_util::lock::Mutex as AsyncMutex;
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderName, HeaderValue, LOCATION};
use http::{HeaderMap, Method, Request};
use indexmap::IndexMap;
use serde_json::{Map, Value};
use url::{Host, Position, Url, form_urlencoded};

use super::discovery_cache::{DEFAULT_DISCOVERY_TTL, DiscoveryCache, DiscoveryCacheEntry};
use super::dpop::{DpopKey, DpopProofClaims, create_dpop_proof};
use super::events::{ClientEvent, EventBus, LogoutReason, Subscription};
use super::http::{
    ReportedError, assert_token_response, build_error, receive_json, sanitize_provider_text, send,
    send_guarded,
};
use super::storage::{
    AuthRequestRecord, AuthRequestStorage, DEFAULT_AUTH_REQUEST_TTL, MemoryTokenStorage,
    RefreshTokenStorage, TokenBundle, TokenStorage,
};
use crate::basic_auth::encode_basic_auth;
use crate::clock::{Clock, SystemClock};
use crate::error::{ErrorCode, OAuth2Error};
use crate::models::{AuthorizationServerMetadata, TokenType};
use crate::pkce::{generate_code_challenge, generate_code_verifier, generate_state};
use crate::secret::SecretString;
use crate::transport::HttpClient;
use crate::url::{SafeReturnToOptions, safe_return_to};

const REFRESH_SKEW: Duration = Duration::from_secs(30);
const MAX_DPOP_NONCE_ORIGINS: usize = 32;
const MAX_DISCOVERY_REDIRECTS: usize = 10;
const DPOP: HeaderName = HeaderName::from_static("dpop");
const DPOP_NONCE: HeaderName = HeaderName::from_static("dpop-nonce");
const FORM: HeaderValue = HeaderValue::from_static("application/x-www-form-urlencoded");
const JSON: HeaderValue = HeaderValue::from_static("application/json");

/// The authorize parameters [`DirectClient::login`] sets itself, which
/// [`LoginOptions::with_extra_param`] and
/// [`DirectClientOptions::with_authorization_param`] may not name.
pub const CLIENT_OWNED_AUTHORIZE_PARAMS: [&str; 10] = [
    "response_type",
    "client_id",
    "redirect_uri",
    "state",
    "code_challenge",
    "code_challenge_method",
    "scope",
    "nonce",
    "request",
    "request_uri",
];

/// The authorization server's endpoints, given explicitly instead of
/// discovered.
///
/// Each must be an `https:` URL; `http:` is accepted for a loopback host
/// only (`localhost`, `*.localhost`, `127.0.0.0/8`, `[::1]`), or on any host
/// with [`DirectClientOptions::with_allow_insecure_endpoints`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AuthorizationServerEndpoints {
    /// The authorization endpoint, for the authorization code flow.
    pub authorization: Option<String>,
    /// The token endpoint, which every grant needs.
    pub token: Option<String>,
    /// The revocation endpoint (RFC 7009).
    pub revocation: Option<String>,
    /// The introspection endpoint (RFC 7662).
    pub introspection: Option<String>,
    /// The device authorization endpoint (RFC 8628).
    pub device_authorization: Option<String>,
    /// The OpenID Connect userinfo endpoint.
    pub user_info: Option<String>,
    /// The OpenID Connect end-session endpoint, for logout.
    pub end_session: Option<String>,
}

impl AuthorizationServerEndpoints {
    /// No endpoints.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the authorization endpoint.
    #[must_use]
    pub fn with_authorization(mut self, url: impl Into<String>) -> Self {
        self.authorization = Some(url.into());
        self
    }

    /// Sets the token endpoint.
    #[must_use]
    pub fn with_token(mut self, url: impl Into<String>) -> Self {
        self.token = Some(url.into());
        self
    }

    /// Sets the revocation endpoint.
    #[must_use]
    pub fn with_revocation(mut self, url: impl Into<String>) -> Self {
        self.revocation = Some(url.into());
        self
    }

    /// Sets the introspection endpoint.
    #[must_use]
    pub fn with_introspection(mut self, url: impl Into<String>) -> Self {
        self.introspection = Some(url.into());
        self
    }

    /// Sets the device authorization endpoint.
    #[must_use]
    pub fn with_device_authorization(mut self, url: impl Into<String>) -> Self {
        self.device_authorization = Some(url.into());
        self
    }

    /// Sets the userinfo endpoint.
    #[must_use]
    pub fn with_user_info(mut self, url: impl Into<String>) -> Self {
        self.user_info = Some(url.into());
        self
    }

    /// Sets the end-session endpoint.
    #[must_use]
    pub fn with_end_session(mut self, url: impl Into<String>) -> Self {
        self.end_session = Some(url.into());
        self
    }

    fn named(&self) -> [(&'static str, Option<&String>); 7] {
        [
            ("authorization", self.authorization.as_ref()),
            ("token", self.token.as_ref()),
            ("revocation", self.revocation.as_ref()),
            ("introspection", self.introspection.as_ref()),
            ("device_authorization", self.device_authorization.as_ref()),
            ("user_info", self.user_info.as_ref()),
            ("end_session", self.end_session.as_ref()),
        ]
    }

    fn adopt(&mut self, metadata: &AuthorizationServerMetadata) {
        let pairs = [
            (&mut self.authorization, &metadata.authorization_endpoint),
            (&mut self.token, &metadata.token_endpoint),
            (&mut self.revocation, &metadata.revocation_endpoint),
            (&mut self.introspection, &metadata.introspection_endpoint),
            (
                &mut self.device_authorization,
                &metadata.device_authorization_endpoint,
            ),
            (&mut self.user_info, &metadata.userinfo_endpoint),
            (&mut self.end_session, &metadata.end_session_endpoint),
        ];
        for (endpoint, discovered) in pairs {
            if let Some(discovered) = discovered.as_ref().filter(|value| !value.is_empty()) {
                *endpoint = Some(discovered.clone());
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Endpoint {
    Authorization,
    Token,
}

impl Endpoint {
    fn name(self) -> &'static str {
        match self {
            Self::Authorization => "authorization",
            Self::Token => "token",
        }
    }

    fn get(self, endpoints: &AuthorizationServerEndpoints) -> Option<String> {
        match self {
            Self::Authorization => endpoints.authorization.clone(),
            Self::Token => endpoints.token.clone(),
        }
    }
}

/// How to build a [`DirectClient`].
///
/// Give it an `issuer`, whose discovery document names the endpoints, or
/// explicit `endpoints`; not both. With a `client_secret` it is a
/// confidential client that authenticates with HTTP Basic; without one it is
/// a public client that sends `client_id` in the body.
#[must_use]
pub struct DirectClientOptions {
    client_id: String,
    http: Arc<dyn HttpClient>,
    client_secret: Option<SecretString>,
    redirect_uri: Option<String>,
    scope: Option<String>,
    authorization_params: IndexMap<String, String>,
    issuer: Option<String>,
    endpoints: Option<AuthorizationServerEndpoints>,
    allow_insecure_endpoints: bool,
    discovery_cache: Option<Arc<dyn DiscoveryCache>>,
    token_storage: Option<Arc<dyn TokenStorage>>,
    refresh_token_storage: Option<Arc<dyn RefreshTokenStorage>>,
    auth_request_storage: Option<Arc<dyn AuthRequestStorage>>,
    auth_request_ttl: Option<Duration>,
    dpop: Option<Option<DpopKey>>,
    clock: Arc<dyn Clock>,
}

impl DirectClientOptions {
    /// Options for the client registered as `client_id`, sending its
    /// requests through `http`.
    pub fn new(client_id: impl Into<String>, http: Arc<dyn HttpClient>) -> Self {
        Self {
            client_id: client_id.into(),
            http,
            client_secret: None,
            redirect_uri: None,
            scope: None,
            authorization_params: IndexMap::new(),
            issuer: None,
            endpoints: None,
            allow_insecure_endpoints: false,
            discovery_cache: None,
            token_storage: None,
            refresh_token_storage: None,
            auth_request_storage: None,
            auth_request_ttl: Some(DEFAULT_AUTH_REQUEST_TTL),
            dpop: None,
            clock: Arc::new(SystemClock),
        }
    }

    /// Makes this a confidential client that authenticates with
    /// `client_secret`. An empty secret is refused by [`DirectClient::new`].
    pub fn with_client_secret(mut self, client_secret: impl Into<SecretString>) -> Self {
        self.client_secret = Some(client_secret.into());
        self
    }

    /// The registered redirect URI, which the authorization code flow needs.
    pub fn with_redirect_uri(mut self, redirect_uri: impl Into<String>) -> Self {
        self.redirect_uri = Some(redirect_uri.into());
        self
    }

    /// The scope requested when a call names none.
    pub fn with_scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = Some(scope.into());
        self
    }

    /// A query parameter every [`DirectClient::login`] sends, such as an API
    /// `audience` or an RFC 8707 `resource`. A call's own prompt and extra
    /// parameters win over it. The names in
    /// [`CLIENT_OWNED_AUTHORIZE_PARAMS`], and any name with a character other
    /// than letters, digits, `_` and `-`, are refused by
    /// [`DirectClient::new`].
    pub fn with_authorization_param(
        mut self,
        name: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        self.authorization_params.insert(name.into(), value.into());
        self
    }

    /// Discovers the endpoints from `issuer`'s metadata document, fetched on
    /// first use and again once it expires.
    pub fn with_issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuer = Some(issuer.into());
        self
    }

    /// Uses `endpoints` and skips discovery.
    pub fn with_endpoints(mut self, endpoints: AuthorizationServerEndpoints) -> Self {
        self.endpoints = Some(endpoints);
        self
    }

    /// Accepts plain `http:` URLs on any host for the issuer, the configured
    /// and discovered endpoints, and a login origin. For a private
    /// development or CI network only: tokens, codes and client credentials
    /// then travel unencrypted.
    pub fn with_allow_insecure_endpoints(mut self, allow: bool) -> Self {
        self.allow_insecure_endpoints = allow;
        self
    }

    /// Reads and writes discovery through `cache`, shared with other
    /// clients. Without one the client keeps its own copy for
    /// [`DEFAULT_DISCOVERY_TTL`].
    pub fn with_discovery_cache(mut self, cache: Arc<dyn DiscoveryCache>) -> Self {
        self.discovery_cache = Some(cache);
        self
    }

    /// Keeps the access token in `storage`. Defaults to
    /// [`MemoryTokenStorage`].
    pub fn with_token_storage(mut self, storage: Arc<dyn TokenStorage>) -> Self {
        self.token_storage = Some(storage);
        self
    }

    /// Keeps the refresh token in `storage`. There is no default: a sign-in
    /// fails until one is given. Use storage that outlives the process, or
    /// [`MemoryRefreshTokenStorage`](super::MemoryRefreshTokenStorage) for
    /// one process and tests.
    pub fn with_refresh_token_storage(mut self, storage: Arc<dyn RefreshTokenStorage>) -> Self {
        self.refresh_token_storage = Some(storage);
        self
    }

    /// Keeps pending sign-ins in `storage` until their callback. There is no
    /// default: [`DirectClient::login`] fails unless this or the call's own
    /// storage is given, since the callback can reach another instance.
    pub fn with_auth_request_storage(mut self, storage: Arc<dyn AuthRequestStorage>) -> Self {
        self.auth_request_storage = Some(storage);
        self
    }

    /// Refuses a callback whose pending sign-in is older than `ttl`; `None`
    /// never does. Defaults to [`DEFAULT_AUTH_REQUEST_TTL`].
    pub fn with_auth_request_ttl(mut self, ttl: Option<Duration>) -> Self {
        self.auth_request_ttl = ttl;
        self
    }

    /// Binds the client's tokens to a DPoP key (RFC 9449): `None` generates
    /// one on first use; `Some` uses yours. A public client's refresh token
    /// is bound to the key too, so a refresh token kept across restarts
    /// needs the same key.
    pub fn with_dpop(mut self, key: Option<DpopKey>) -> Self {
        self.dpop = Some(key);
        self
    }

    /// Reads the time from `clock`. Defaults to [`SystemClock`].
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }
}

impl fmt::Debug for DirectClientOptions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DirectClientOptions")
            .field("client_id", &self.client_id)
            .field("confidential", &self.client_secret.is_some())
            .field("issuer", &self.issuer)
            .field("endpoints", &self.endpoints)
            .finish_non_exhaustive()
    }
}

/// Options for [`DirectClient::login`].
#[derive(Clone, Default)]
#[must_use]
pub struct LoginOptions {
    return_to: Option<String>,
    scope: Option<String>,
    prompt: Option<String>,
    extra_params: IndexMap<String, String>,
    origin: Option<String>,
    auth_request_storage: Option<Arc<dyn AuthRequestStorage>>,
    redirect_uri: Option<String>,
}

impl LoginOptions {
    /// No options.
    pub fn new() -> Self {
        Self::default()
    }

    /// Where to go after sign-in, stored with the pending request as given.
    pub fn with_return_to(mut self, return_to: impl Into<String>) -> Self {
        self.return_to = Some(return_to.into());
        self
    }

    /// Requests `scope` instead of the client's default.
    pub fn with_scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = Some(scope.into());
        self
    }

    /// Sends the OpenID Connect `prompt` parameter.
    pub fn with_prompt(mut self, prompt: impl Into<String>) -> Self {
        self.prompt = Some(prompt.into());
        self
    }

    /// Sets a query parameter on the authorize URL, over a client default
    /// of the same name. The names in [`CLIENT_OWNED_AUTHORIZE_PARAMS`]
    /// (matched case-insensitively) and names with a character other than
    /// letters, digits, `_` and `-` are refused.
    pub fn with_extra_param(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.extra_params.insert(name.into(), value.into());
        self
    }

    /// Moves the authorize URL and the `redirect_uri` to `origin`, keeping
    /// their paths, for one client serving several origins. The matching
    /// exchange is given the same origin.
    pub fn with_origin(mut self, origin: impl Into<String>) -> Self {
        self.origin = Some(origin.into());
        self
    }

    /// Stores the pending request in `storage` instead of the client's. The
    /// matching exchange must read from storage that holds it.
    pub fn with_auth_request_storage(mut self, storage: Arc<dyn AuthRequestStorage>) -> Self {
        self.auth_request_storage = Some(storage);
        self
    }

    /// Sends this `redirect_uri` verbatim. The matching exchange must send
    /// the same one (RFC 6749 section 4.1.3).
    pub fn with_redirect_uri(mut self, redirect_uri: impl Into<String>) -> Self {
        self.redirect_uri = Some(redirect_uri.into());
        self
    }
}

impl fmt::Debug for LoginOptions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LoginOptions")
            .field("return_to", &self.return_to)
            .field("scope", &self.scope)
            .field("prompt", &self.prompt)
            .field("extra_params", &self.extra_params)
            .field("origin", &self.origin)
            .field("redirect_uri", &self.redirect_uri)
            .finish_non_exhaustive()
    }
}

/// What [`DirectClient::login`] returns.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct AuthorizationRedirect {
    /// The authorize URL to send the user to.
    pub url: String,
    /// The `state` the callback will echo back.
    pub state: String,
}

/// Options for [`DirectClient::verify_authorization_response_issuer`] and
/// [`DirectClient::handle_authorization_callback`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[must_use]
pub struct VerifyIssuerOptions {
    origin: Option<String>,
}

impl VerifyIssuerOptions {
    /// No options.
    pub fn new() -> Self {
        Self::default()
    }

    /// The origin [`LoginOptions::with_origin`] moved the authorize URL to.
    /// The issuer moved to that origin, path kept, is accepted too.
    pub fn with_origin(mut self, origin: impl Into<String>) -> Self {
        self.origin = Some(origin.into());
        self
    }
}

/// What [`DirectClient::handle_authorization_callback`] returns.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct AuthorizationCallbackResult {
    /// The tokens now stored on the client.
    pub tokens: TokenBundle,
    /// The return-to path recorded at login, passed through
    /// [`safe_return_to`] so a value that is not an in-app path is `/`.
    pub return_to: Option<String>,
}

/// Options for [`DirectClient::exchange_authorization_code`].
#[derive(Clone, Default)]
#[must_use]
pub struct ExchangeOptions {
    origin: Option<String>,
    redirect_uri: Option<String>,
    auth_request_storage: Option<Arc<dyn AuthRequestStorage>>,
}

impl ExchangeOptions {
    /// No options.
    pub fn new() -> Self {
        Self::default()
    }

    /// Moves the configured `redirect_uri` to `origin`, as
    /// [`LoginOptions::with_origin`] did.
    pub fn with_origin(mut self, origin: impl Into<String>) -> Self {
        self.origin = Some(origin.into());
        self
    }

    /// Sends this `redirect_uri` verbatim.
    pub fn with_redirect_uri(mut self, redirect_uri: impl Into<String>) -> Self {
        self.redirect_uri = Some(redirect_uri.into());
        self
    }

    /// Reads the pending request from `storage`.
    pub fn with_auth_request_storage(mut self, storage: Arc<dyn AuthRequestStorage>) -> Self {
        self.auth_request_storage = Some(storage);
        self
    }
}

impl fmt::Debug for ExchangeOptions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExchangeOptions")
            .field("origin", &self.origin)
            .field("redirect_uri", &self.redirect_uri)
            .finish_non_exhaustive()
    }
}

/// What the exchange primitives return, without storing anything.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ExchangeResult {
    /// The token bundle.
    pub tokens: TokenBundle,
    /// The refresh token the server issued with this response.
    pub refresh_token: Option<SecretString>,
    /// The return-to path recorded at login, unchanged.
    pub return_to: Option<String>,
    /// [`AuthRequestRecord::max_age`] as recorded at login.
    pub max_age: Option<Option<u64>>,
    /// [`AuthRequestRecord::scope_forwarded`] as recorded at login.
    pub scope_forwarded: Option<bool>,
    /// [`AuthRequestRecord::replaces_session`] as recorded at login.
    pub replaces_session: Option<SecretString>,
    /// The token endpoint's response as it arrived.
    pub raw: Map<String, Value>,
}

#[derive(Default)]
struct State {
    endpoints: AuthorizationServerEndpoints,
    metadata: Option<Arc<AuthorizationServerMetadata>>,
    metadata_expires_at: Option<SystemTime>,
    dpop_key: Option<Arc<DpopKey>>,
    dpop_nonces: IndexMap<String, String>,
    last_refresh: Option<RefreshOutcome>,
    callbacks: HashMap<String, Arc<AsyncMutex<Option<CallbackOutcome>>>>,
}

type CallbackOutcome = Result<AuthorizationCallbackResult, OAuth2Error>;

struct RefreshOutcome {
    ticket: u64,
    version: u64,
    result: Result<SecretString, OAuth2Error>,
}

/// The OAuth 2.0 client for servers, command-line tools and native apps that
/// talk to the authorization server themselves and keep the tokens.
///
/// It drives the authorization code flow with PKCE, the refresh and client
/// credentials grants, and DPoP, and emits [`ClientEvent`]s as the session
/// changes. [`exchange_authorization_code`](Self::exchange_authorization_code)
/// and [`exchange_refresh_token`](Self::exchange_refresh_token) store nothing
/// and emit nothing, for a server that keeps many sessions' tokens itself.
///
/// ```
/// use std::sync::Arc;
///
/// use udibo_oauth2::client::{
///     AuthorizationServerEndpoints, DirectClient, DirectClientOptions, LoginOptions,
///     MemoryAuthRequestStorage,
/// };
/// # use udibo_oauth2::transport::{HttpClient, HttpError, HttpLimits};
/// # struct Offline;
/// # #[async_trait::async_trait]
/// # impl HttpClient for Offline {
/// #     async fn send(&self, _: http::Request<bytes::Bytes>, _: HttpLimits)
/// #         -> Result<http::Response<bytes::Bytes>, HttpError> {
/// #         Err(HttpError::Timeout)
/// #     }
/// # }
/// # let http = Arc::new(Offline);
///
/// let client = DirectClient::new(
///     DirectClientOptions::new("cli", http)
///         .with_endpoints(
///             AuthorizationServerEndpoints::new()
///                 .with_authorization("https://auth.example/authorize")
///                 .with_token("https://auth.example/token"),
///         )
///         .with_redirect_uri("http://127.0.0.1:8400/callback")
///         .with_auth_request_storage(Arc::new(MemoryAuthRequestStorage::new())),
/// )
/// .unwrap();
/// let redirect = futures_executor::block_on(client.login(LoginOptions::new())).unwrap();
/// assert!(redirect.url.starts_with("https://auth.example/authorize?"));
/// ```
pub struct DirectClient {
    events: EventBus,
    http: Arc<dyn HttpClient>,
    clock: Arc<dyn Clock>,
    client_id: String,
    client_secret: Option<SecretString>,
    redirect_uri: Option<String>,
    scope: Option<String>,
    authorization_params: IndexMap<String, String>,
    issuer: Option<String>,
    discovery_cache: Option<Arc<dyn DiscoveryCache>>,
    token_storage: Arc<dyn TokenStorage>,
    refresh_token_storage: Option<Arc<dyn RefreshTokenStorage>>,
    auth_request_storage: Option<Arc<dyn AuthRequestStorage>>,
    auth_request_ttl: Option<Duration>,
    allow_insecure_endpoints: bool,
    dpop: bool,
    session_version: AtomicU64,
    refresh_tickets: AtomicU64,
    session_writes: AsyncMutex<()>,
    refresh_lock: AsyncMutex<()>,
    discovery_lock: AsyncMutex<()>,
    state: Mutex<State>,
}

impl DirectClient {
    /// Builds a client from `options`.
    ///
    /// # Errors
    ///
    /// `server_error`, as a misconfiguration, when both an issuer and
    /// endpoints are given, the client secret is empty, an authorization
    /// parameter names one the client owns or has a character other than
    /// letters, digits, `_` and `-`, or the issuer or an endpoint is not an
    /// `https:` URL (`http:` is accepted for a loopback host, or any host
    /// with [`DirectClientOptions::with_allow_insecure_endpoints`]).
    pub fn new(options: DirectClientOptions) -> Result<Self, OAuth2Error> {
        if options.issuer.is_some() && options.endpoints.is_some() {
            return Err(misconfigured(
                "pass either endpoints or an issuer, not both".to_owned(),
            ));
        }
        if options
            .client_secret
            .as_ref()
            .is_some_and(SecretString::is_empty)
        {
            return Err(misconfigured(
                "the client secret is empty; a confidential client cannot authenticate with a \
                 blank secret. Leave it out for a public client."
                    .to_owned(),
            ));
        }
        assert_no_client_owned_params(&options.authorization_params, "authorization_params")?;
        let allow_insecure = options.allow_insecure_endpoints;
        if let Some(issuer) = &options.issuer
            && let Some(reason) = unsafe_endpoint_reason(issuer, allow_insecure)
        {
            return Err(misconfigured(format!(
                "issuer {issuer:?} {reason}. The client fetches its discovery document, which \
                 names every endpoint, from the issuer."
            )));
        }
        let endpoints = options.endpoints.unwrap_or_default();
        for (name, value) in endpoints.named() {
            if let Some(value) = value
                && let Some(reason) = unsafe_endpoint_reason(value, allow_insecure)
            {
                return Err(misconfigured(format!(
                    "endpoints.{name} {value:?} {reason}. The client sends credentials to its \
                     endpoints."
                )));
            }
        }
        let dpop = options.dpop.is_some();
        let dpop_key = options.dpop.flatten().map(Arc::new);
        Ok(Self {
            events: EventBus::new(),
            http: options.http,
            clock: options.clock,
            client_id: options.client_id,
            client_secret: options.client_secret,
            redirect_uri: options.redirect_uri,
            scope: options.scope,
            authorization_params: options.authorization_params,
            issuer: options.issuer,
            discovery_cache: options.discovery_cache,
            token_storage: options
                .token_storage
                .unwrap_or_else(|| Arc::new(MemoryTokenStorage::new())),
            refresh_token_storage: options.refresh_token_storage,
            auth_request_storage: options.auth_request_storage,
            auth_request_ttl: options.auth_request_ttl,
            allow_insecure_endpoints: allow_insecure,
            dpop,
            session_version: AtomicU64::new(0),
            refresh_tickets: AtomicU64::new(0),
            session_writes: AsyncMutex::new(()),
            refresh_lock: AsyncMutex::new(()),
            discovery_lock: AsyncMutex::new(()),
            state: Mutex::new(State {
                endpoints,
                dpop_key,
                ..State::default()
            }),
        })
    }

    /// Calls `listener` with every [`ClientEvent`] this client emits, until
    /// the returned subscription is unsubscribed.
    pub fn subscribe(
        &self,
        listener: impl Fn(&ClientEvent) + Send + Sync + 'static,
    ) -> Subscription {
        self.events.subscribe(listener)
    }

    /// Whether the client has a secret and authenticates with HTTP Basic.
    pub fn is_confidential(&self) -> bool {
        self.client_secret.is_some()
    }

    /// Whether the client binds its tokens with DPoP.
    pub fn uses_dpop(&self) -> bool {
        self.dpop
    }

    /// The client's `client_id`, a public identifier.
    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    /// The configured `redirect_uri`.
    pub fn redirect_uri(&self) -> Option<&str> {
        self.redirect_uri.as_deref()
    }

    /// The metadata discovery last returned, if it has run.
    pub fn metadata(&self) -> Option<Arc<AuthorizationServerMetadata>> {
        self.lock().metadata.clone()
    }

    /// The authorization endpoint, when configured or already discovered.
    pub fn authorization_endpoint(&self) -> Option<String> {
        self.lock().endpoints.authorization.clone()
    }

    /// The end-session endpoint, when configured or already discovered.
    pub fn end_session_endpoint(&self) -> Option<String> {
        self.lock().endpoints.end_session.clone()
    }

    /// Fetches the issuer's metadata, or returns the copy in hand while it
    /// is fresh.
    ///
    /// It tries `/.well-known/oauth-authorization-server` (RFC 8414), then
    /// `/.well-known/openid-configuration`, following up to 10 redirects,
    /// since the request carries no credential. Concurrent calls share one
    /// fetch, and a failure is not kept, so the next call retries. With a
    /// [`DiscoveryCache`] the copy expires when the cache's entry does;
    /// without one it expires [`DEFAULT_DISCOVERY_TTL`] after the fetch.
    ///
    /// # Errors
    ///
    /// - `server_error` when the client has endpoints instead of an issuer,
    ///   the document reports another issuer or none, or names an endpoint
    ///   that is not `https:` (nothing from it is kept), or the server
    ///   answers with something other than a JSON object.
    /// - `temporarily_unavailable` when the server cannot be reached.
    /// - The error the server reported.
    pub async fn discover(&self) -> Result<Arc<AuthorizationServerMetadata>, OAuth2Error> {
        if let Some(metadata) = self.fresh_metadata() {
            return Ok(metadata);
        }
        let Some(issuer) = self.issuer.as_deref() else {
            return Err(OAuth2Error::new(
                ErrorCode::Server,
                "discovery needs an issuer; this client was given explicit endpoints",
            ));
        };
        let _discovering = self.discovery_lock.lock().await;
        if let Some(metadata) = self.fresh_metadata() {
            return Ok(metadata);
        }
        let entry = match &self.discovery_cache {
            Some(cache) => {
                cache
                    .resolve(issuer, Box::pin(self.fetch_metadata(issuer)))
                    .await?
            }
            None => {
                let metadata = self.fetch_metadata(issuer).await?;
                DiscoveryCacheEntry::new(
                    Arc::new(metadata),
                    self.clock.now().checked_add(DEFAULT_DISCOVERY_TTL),
                )
            }
        };
        assert_safe_discovered_endpoints(&entry.metadata, self.allow_insecure_endpoints)?;
        let mut state = self.lock();
        state.endpoints.adopt(&entry.metadata);
        state.metadata = Some(Arc::clone(&entry.metadata));
        state.metadata_expires_at = entry.expires_at;
        Ok(entry.metadata)
    }

    fn fresh_metadata(&self) -> Option<Arc<AuthorizationServerMetadata>> {
        let state = self.lock();
        let metadata = state.metadata.as_ref()?;
        let fresh = state
            .metadata_expires_at
            .is_none_or(|expires_at| self.clock.now() < expires_at);
        fresh.then(|| Arc::clone(metadata))
    }

    async fn fetch_metadata(
        &self,
        issuer: &str,
    ) -> Result<AuthorizationServerMetadata, OAuth2Error> {
        let base = if issuer.ends_with('/') {
            issuer.to_owned()
        } else {
            format!("{issuer}/")
        };
        let base = Url::parse(&base).map_err(|error| {
            OAuth2Error::new(ErrorCode::Server, "the issuer is not a URL").with_source(error)
        })?;
        let mut last_error = None;
        for path in [
            ".well-known/oauth-authorization-server",
            ".well-known/openid-configuration",
        ] {
            let attempt = match base.join(path) {
                Ok(url) => self.fetch_document(url, issuer).await,
                Err(error) => Err(OAuth2Error::new(
                    ErrorCode::Server,
                    "could not build the discovery URL",
                )
                .with_source(error)),
            };
            match attempt {
                Ok(metadata) => {
                    assert_safe_discovered_endpoints(&metadata, self.allow_insecure_endpoints)?;
                    return Ok(metadata);
                }
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or_else(|| OAuth2Error::new(ErrorCode::Server, "discovery failed")))
    }

    async fn fetch_document(
        &self,
        mut url: Url,
        issuer: &str,
    ) -> Result<AuthorizationServerMetadata, OAuth2Error> {
        const WHAT: &str = "discovery endpoint";
        let mut redirects = 0;
        let response = loop {
            let request = Request::get(url.as_str())
                .header(ACCEPT, JSON)
                .body(Bytes::new())
                .map_err(|error| request_error(WHAT, error))?;
            let response = send(&*self.http, request, WHAT).await?;
            if !response.status().is_redirection() {
                break response;
            }
            let location = response
                .headers()
                .get(LOCATION)
                .and_then(|value| value.to_str().ok())
                .and_then(|location| url.join(location).ok());
            match location {
                Some(next) if redirects < MAX_DISCOVERY_REDIRECTS => {
                    url = next;
                    redirects += 1;
                }
                _ => {
                    return Err(OAuth2Error::new(
                        ErrorCode::Server,
                        format!(
                            "the {WHAT} answered with a redirect (HTTP {}) the client could not \
                             follow",
                            response.status().as_u16()
                        ),
                    ));
                }
            }
        };
        let document = receive_json(&response, WHAT)?;
        assert_issuer(&document, issuer)?;
        serde_json::from_value(Value::Object(document)).map_err(|error| {
            OAuth2Error::new(
                ErrorCode::Server,
                "the discovery document is not authorization server metadata",
            )
            .with_source(error)
        })
    }

    async fn endpoint(&self, endpoint: Endpoint) -> Result<Option<String>, OAuth2Error> {
        if self.issuer.is_some() && self.fresh_metadata().is_none() {
            self.discover().await?;
        }
        Ok(endpoint.get(&self.lock().endpoints))
    }

    async fn require_endpoint(&self, endpoint: Endpoint) -> Result<String, OAuth2Error> {
        self.endpoint(endpoint).await?.ok_or_else(|| {
            OAuth2Error::new(
                ErrorCode::Server,
                format!("the {} endpoint is not configured", endpoint.name()),
            )
        })
    }

    fn resolve_redirect_uri(
        &self,
        origin: Option<&str>,
        redirect_uri: Option<&str>,
    ) -> Result<Option<String>, OAuth2Error> {
        if let Some(redirect_uri) = redirect_uri.filter(|value| !value.is_empty()) {
            return Ok(Some(redirect_uri.to_owned()));
        }
        match (&self.redirect_uri, origin.filter(|value| !value.is_empty())) {
            (Some(configured), Some(origin)) => with_origin(configured, origin).map(Some),
            (configured, _) => Ok(configured.clone()),
        }
    }

    /// Builds the PKCE-protected authorize URL and stores the code verifier
    /// under the returned `state`. Send the user to `url`; the callback then
    /// calls [`handle_authorization_callback`](Self::handle_authorization_callback).
    ///
    /// # Errors
    ///
    /// - `server_error` when neither the client nor the call has
    ///   auth-request storage, an extra parameter is refused, the origin is
    ///   not `https:` (`http:` is accepted for a loopback host), or no
    ///   authorization endpoint is configured or discovered.
    /// - The error discovery or the storage returned.
    pub async fn login(&self, options: LoginOptions) -> Result<AuthorizationRedirect, OAuth2Error> {
        assert_no_client_owned_params(&options.extra_params, "extra_params")?;
        if let Some(origin) = &options.origin
            && let Some(reason) = unsafe_endpoint_reason(origin, self.allow_insecure_endpoints)
        {
            return Err(misconfigured(format!(
                "login origin {origin:?} {reason}. The authorize URL is moved to this origin."
            )));
        }
        let storage = match options.auth_request_storage {
            Some(storage) => storage,
            None => self.require_auth_request_storage()?,
        };
        let base = self.require_endpoint(Endpoint::Authorization).await?;
        let endpoint = match &options.origin {
            Some(origin) => with_origin(&base, origin)?,
            None => base,
        };
        let redirect_uri =
            self.resolve_redirect_uri(options.origin.as_deref(), options.redirect_uri.as_deref())?;
        let state = generate_state();
        let code_verifier = generate_code_verifier();
        let code_challenge = generate_code_challenge(&code_verifier);
        let scope = options.scope.or_else(|| self.scope.clone());

        let mut record = AuthRequestRecord::new(code_verifier, self.clock.now());
        record.return_to = options.return_to;
        record.scope = scope.clone();
        storage.set(&state, record).await?;

        let mut url = Url::parse(&endpoint).map_err(|error| {
            OAuth2Error::new(ErrorCode::Server, "the authorization endpoint is not a URL")
                .with_source(error)
        })?;
        let mut params: Vec<(String, String)> = url
            .query_pairs()
            .filter(|(name, _)| !is_client_owned_param(name))
            .map(|(name, value)| (name.into_owned(), value.into_owned()))
            .collect();
        set_param(&mut params, "response_type", "code");
        set_param(&mut params, "client_id", &self.client_id);
        set_param(&mut params, "state", &state);
        set_param(&mut params, "code_challenge", &code_challenge);
        set_param(&mut params, "code_challenge_method", "S256");
        if let Some(redirect_uri) = redirect_uri.as_deref().filter(|value| !value.is_empty()) {
            set_param(&mut params, "redirect_uri", redirect_uri);
        }
        if let Some(scope) = scope.as_deref().filter(|value| !value.is_empty()) {
            set_param(&mut params, "scope", scope);
        }
        let mut extra = self.authorization_params.clone();
        if let Some(prompt) = options.prompt.filter(|value| !value.is_empty()) {
            extra.insert("prompt".to_owned(), prompt);
        }
        extra.extend(options.extra_params);
        for (name, value) in &extra {
            set_param(&mut params, name, value);
        }
        url.set_query(None);
        if !params.is_empty() {
            url.query_pairs_mut().extend_pairs(&params);
        }
        Ok(AuthorizationRedirect {
            url: url.into(),
            state,
        })
    }

    /// Completes the authorization code flow: checks the response's `iss`,
    /// exchanges the code, stores the tokens and emits
    /// [`ClientEvent::Authenticated`].
    ///
    /// `params` is the callback's form-encoded response parameters: the
    /// redirect URL's query, or the body of a `form_post` response. A second
    /// call with the same `code` while the first is still running gets the
    /// first call's result instead of redeeming the code twice.
    ///
    /// # Errors
    ///
    /// - The error the response carries (`?error=…`), as its own code.
    /// - `invalid_request` when the response's `iss` is refused.
    /// - `server_error` when the client has no auth-request or refresh-token
    ///   storage, checked before the pending request is claimed.
    /// - `invalid_request` when `code` or `state` is missing.
    /// - `invalid_grant` when `state` is unknown or expired.
    /// - `temporarily_unavailable` when the token endpoint cannot be reached.
    /// - The error the token endpoint returned.
    pub async fn handle_authorization_callback(
        &self,
        params: &str,
        options: &VerifyIssuerOptions,
    ) -> Result<AuthorizationCallbackResult, OAuth2Error> {
        let params = CallbackParams::parse(params);
        let origin = options.origin.as_deref();
        if let Some(error) = params.get("error").filter(|value| !value.is_empty()) {
            let error = match self.issuer_refusal(&params, origin).await? {
                Some(refusal) => refusal,
                None => build_error(
                    &ReportedError::new(
                        error,
                        params
                            .get("error_description")
                            .or(Some("authorization error")),
                        params.get("error_uri"),
                    ),
                    None,
                ),
            };
            self.emit_error(&error);
            return Err(error);
        }
        self.require_auth_request_storage()?;
        self.require_refresh_token_storage()?;
        let code = params
            .get("code")
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                OAuth2Error::new(ErrorCode::InvalidRequest, "callback missing `code`")
            })?;
        let state = params
            .get("state")
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                OAuth2Error::new(ErrorCode::InvalidRequest, "callback missing `state`")
            })?;

        let slot = Arc::clone(self.lock().callbacks.entry(code.to_owned()).or_default());
        let result = {
            let mut outcome = slot.lock().await;
            match outcome.as_ref() {
                Some(result) => result.clone(),
                None => {
                    let result = self.exchange_code(code, state, &params, origin).await;
                    *outcome = Some(result.clone());
                    result
                }
            }
        };
        let mut state = self.lock();
        let unshared = state
            .callbacks
            .get(code)
            .is_some_and(|held| Arc::ptr_eq(held, &slot) && Arc::strong_count(held) == 2);
        if unshared {
            state.callbacks.remove(code);
        }
        result
    }

    async fn exchange_code(
        &self,
        code: &str,
        state: &str,
        params: &CallbackParams,
        origin: Option<&str>,
    ) -> Result<AuthorizationCallbackResult, OAuth2Error> {
        let version = self.session_version.fetch_add(1, Ordering::SeqCst) + 1;
        if let Some(refusal) = self.issuer_refusal(params, origin).await? {
            self.emit_error(&refusal);
            return Err(refusal);
        }
        let result = self
            .exchange_authorization_code(code, state, &ExchangeOptions::new())
            .await?;
        let tokens = self.save_tokens(&result.raw, version, false).await?;
        self.events.emit(&ClientEvent::Authenticated {
            tokens: tokens.clone(),
        });
        let return_to = result.return_to.as_deref().map(|value| {
            safe_return_to(Some(value), "/", &SafeReturnToOptions::default()).to_owned()
        });
        Ok(AuthorizationCallbackResult { tokens, return_to })
    }

    /// Checks an authorization response's `iss` (RFC 9207), which tells a
    /// client that signs in with several authorization servers which one
    /// answered. Call it before
    /// [`exchange_authorization_code`](Self::exchange_authorization_code),
    /// on every response, error responses included;
    /// [`handle_authorization_callback`](Self::handle_authorization_callback)
    /// calls it itself.
    ///
    /// With an issuer, it refuses an `iss` that is not exactly the
    /// discovered issuer, more than one `iss`, and a missing `iss` when the
    /// metadata advertises `authorization_response_iss_parameter_supported`.
    /// A client with explicit endpoints has no issuer and accepts every
    /// response.
    ///
    /// # Errors
    ///
    /// `invalid_request` when the response is refused, or the error
    /// discovery returned.
    pub async fn verify_authorization_response_issuer(
        &self,
        params: &str,
        options: &VerifyIssuerOptions,
    ) -> Result<(), OAuth2Error> {
        let params = CallbackParams::parse(params);
        match self
            .issuer_refusal(&params, options.origin.as_deref())
            .await?
        {
            Some(refusal) => Err(refusal),
            None => Ok(()),
        }
    }

    async fn issuer_refusal(
        &self,
        params: &CallbackParams,
        origin: Option<&str>,
    ) -> Result<Option<OAuth2Error>, OAuth2Error> {
        if self.issuer.is_none() {
            return Ok(None);
        }
        let metadata = self.discover().await?;
        let mut accepted = vec![metadata.issuer.clone()];
        if let Some(origin) = origin.filter(|value| !value.is_empty())
            && let Some(moved) = issuer_at_origin(&metadata.issuer, origin)
        {
            accepted.push(moved);
        }
        let problem = authorization_response_issuer_problem(
            &params.get_all("iss"),
            &accepted,
            metadata.authorization_response_iss_parameter_supported == Some(true),
        );
        Ok(problem.map(|problem| OAuth2Error::new(ErrorCode::InvalidRequest, problem)))
    }

    /// Exchanges an authorization code for tokens **without storing them**
    /// or emitting anything, for a server that keeps many sessions' tokens
    /// itself. A single-session client calls
    /// [`handle_authorization_callback`](Self::handle_authorization_callback)
    /// instead.
    ///
    /// The pending request is claimed under `state` before the token call,
    /// so it is used up whether or not the exchange succeeds. It does not
    /// see the response's `iss`: call
    /// [`verify_authorization_response_issuer`](Self::verify_authorization_response_issuer)
    /// first.
    ///
    /// # Errors
    ///
    /// - `server_error` when neither the client nor the call has
    ///   auth-request storage.
    /// - `invalid_grant` when `state` is unknown or older than the
    ///   auth-request TTL.
    /// - `temporarily_unavailable` when the token endpoint cannot be reached.
    /// - The error the token endpoint returned.
    pub async fn exchange_authorization_code(
        &self,
        code: &str,
        state: &str,
        options: &ExchangeOptions,
    ) -> Result<ExchangeResult, OAuth2Error> {
        let storage = match &options.auth_request_storage {
            Some(storage) => Arc::clone(storage),
            None => self.require_auth_request_storage()?,
        };
        let record = storage
            .take(state)
            .await?
            .ok_or_else(|| OAuth2Error::new(ErrorCode::InvalidGrant, "unknown state parameter"))?;
        if let Some(ttl) = self.auth_request_ttl {
            let age = self
                .clock
                .now()
                .duration_since(record.created_at)
                .unwrap_or_default();
            if age > ttl {
                return Err(OAuth2Error::new(
                    ErrorCode::InvalidGrant,
                    "authorization request expired",
                ));
            }
        }
        let mut body = vec![
            ("grant_type", "authorization_code".to_owned()),
            ("code", code.to_owned()),
            (
                "code_verifier",
                record.code_verifier.expose_secret().to_owned(),
            ),
        ];
        let redirect_uri =
            self.resolve_redirect_uri(options.origin.as_deref(), options.redirect_uri.as_deref())?;
        if let Some(redirect_uri) = redirect_uri.filter(|value| !value.is_empty()) {
            body.push(("redirect_uri", redirect_uri));
        }
        let raw = self.post_token(body).await?;
        Ok(ExchangeResult {
            tokens: response_to_bundle(&raw, self.clock.now()),
            refresh_token: string_field(&raw, "refresh_token").map(SecretString::from),
            return_to: record.return_to,
            max_age: record.max_age,
            scope_forwarded: record.scope_forwarded,
            replaces_session: record.replaces_session,
            raw,
        })
    }

    /// Exchanges a refresh token for new tokens **without storing them** or
    /// emitting anything, for a server that keeps many sessions' tokens
    /// itself. A single-session client calls [`refresh`](Self::refresh).
    ///
    /// # Errors
    ///
    /// `temporarily_unavailable` when the token endpoint cannot be reached,
    /// or the error it returned.
    pub async fn exchange_refresh_token(
        &self,
        refresh_token: &str,
    ) -> Result<ExchangeResult, OAuth2Error> {
        let raw = self
            .post_token(vec![
                ("grant_type", "refresh_token".to_owned()),
                ("refresh_token", refresh_token.to_owned()),
            ])
            .await?;
        Ok(ExchangeResult {
            tokens: response_to_bundle(&raw, self.clock.now()),
            refresh_token: string_field(&raw, "refresh_token").map(SecretString::from),
            return_to: None,
            max_age: None,
            scope_forwarded: None,
            replaces_session: None,
            raw,
        })
    }

    /// Gets a token with the `client_credentials` grant, stores it and
    /// emits [`ClientEvent::Authenticated`]. `scope` overrides the client's
    /// default.
    ///
    /// # Errors
    ///
    /// - `unauthorized_client` for a public client (RFC 6749 section 4.4).
    /// - `temporarily_unavailable` when the token endpoint cannot be reached.
    /// - The error the token endpoint returned.
    pub async fn get_client_credentials_token(
        &self,
        scope: Option<&str>,
    ) -> Result<TokenBundle, OAuth2Error> {
        if !self.is_confidential() {
            return Err(OAuth2Error::new(
                ErrorCode::UnauthorizedClient,
                "client_credentials needs a confidential client; give the client a secret",
            ));
        }
        let mut body = vec![("grant_type", "client_credentials".to_owned())];
        if let Some(scope) = scope
            .or(self.scope.as_deref())
            .filter(|value| !value.is_empty())
        {
            body.push(("scope", scope.to_owned()));
        }
        let version = self.session_version.fetch_add(1, Ordering::SeqCst) + 1;
        let raw = self.post_token(body).await?;
        let tokens = self.save_tokens(&raw, version, false).await?;
        self.events.emit(&ClientEvent::Authenticated {
            tokens: tokens.clone(),
        });
        Ok(tokens)
    }

    /// Refreshes the access token with the stored refresh token, stores the
    /// result and emits [`ClientEvent::TokenRefreshed`]. Concurrent calls
    /// share one refresh.
    ///
    /// When the server refuses the refresh token with `invalid_grant`, the
    /// stored session is cleared and [`ClientEvent::LoggedOut`] is emitted;
    /// if the refresh-token storage meanwhile holds a different token,
    /// because another client sharing it rotated first, the refresh retries
    /// once with that token instead. A refresh that revives a session with
    /// no stored access token also emits [`ClientEvent::Authenticated`].
    ///
    /// # Errors
    ///
    /// - `invalid_grant` when no refresh token is stored, the stored one is
    ///   dead, or the session changed during the refresh.
    /// - The error the refresh-token storage returned, which leaves the
    ///   session alone.
    /// - `temporarily_unavailable` when the token endpoint cannot be reached.
    /// - The error the token endpoint returned.
    pub async fn refresh(&self) -> Result<SecretString, OAuth2Error> {
        self.shared_refresh(true).await
    }

    async fn shared_refresh(&self, report_transient: bool) -> Result<SecretString, OAuth2Error> {
        let ticket = self.refresh_tickets.load(Ordering::SeqCst);
        let version = self.session_version.load(Ordering::SeqCst);
        let _refreshing = self.refresh_lock.lock().await;
        if let Some(outcome) = &self.lock().last_refresh
            && outcome.ticket > ticket
            && outcome.version == version
        {
            return outcome.result.clone();
        }
        let started = self.session_version.load(Ordering::SeqCst);
        let result = self.do_refresh(report_transient).await;
        let ticket = self.refresh_tickets.fetch_add(1, Ordering::SeqCst) + 1;
        self.lock().last_refresh = Some(RefreshOutcome {
            ticket,
            version: started,
            result: result.clone(),
        });
        result
    }

    async fn do_refresh(&self, report_transient: bool) -> Result<SecretString, OAuth2Error> {
        let (version, refresh_token, revives_empty_bundle) = {
            let _writing = self.session_writes.lock().await;
            let version = self.session_version.load(Ordering::SeqCst);
            let refresh_token = self.read_refresh_token(report_transient).await?;
            let bundle = self.token_storage.get().await.ok();
            let revives = matches!(&bundle, Some(None))
                || matches!(&bundle, Some(Some(tokens)) if tokens.access_token.is_empty());
            (version, refresh_token, revives)
        };
        let session_changed =
            || OAuth2Error::new(ErrorCode::InvalidGrant, "session changed during refresh");
        if version != self.session_version.load(Ordering::SeqCst) {
            return Err(session_changed());
        }
        let Some(mut presented) = refresh_token else {
            return Err(OAuth2Error::new(
                ErrorCode::InvalidGrant,
                "no refresh token available",
            ));
        };
        let mut retried = false;
        loop {
            let attempt = async {
                let raw = self
                    .post_token(vec![
                        ("grant_type", "refresh_token".to_owned()),
                        ("refresh_token", presented.expose_secret().to_owned()),
                    ])
                    .await?;
                self.save_tokens(&raw, version, true).await
            };
            match attempt.await {
                Ok(tokens) => {
                    self.events.emit(&ClientEvent::TokenRefreshed {
                        tokens: tokens.clone(),
                    });
                    if revives_empty_bundle {
                        self.events.emit(&ClientEvent::Authenticated {
                            tokens: tokens.clone(),
                        });
                    }
                    return Ok(tokens.access_token);
                }
                Err(error) => {
                    if version != self.session_version.load(Ordering::SeqCst) {
                        return Err(session_changed());
                    }
                    if error.code() == ErrorCode::InvalidGrant {
                        match self
                            .clear_session_unless_replaced(&presented, version)
                            .await?
                        {
                            ClearOutcome::Superseded => return Err(session_changed()),
                            ClearOutcome::Cleared => {
                                self.events.emit(&ClientEvent::LoggedOut {
                                    reason: LogoutReason::InvalidGrant,
                                });
                            }
                            ClearOutcome::Replaced(replacement) if !retried => {
                                presented = replacement;
                                retried = true;
                                continue;
                            }
                            ClearOutcome::Replaced(_) => {}
                        }
                    } else if report_transient {
                        self.emit_error(&error);
                    }
                    return Err(error);
                }
            }
        }
    }

    async fn read_refresh_token(
        &self,
        report_transient: bool,
    ) -> Result<Option<SecretString>, OAuth2Error> {
        let Some(storage) = &self.refresh_token_storage else {
            return Ok(None);
        };
        storage.get().await.inspect_err(|error| {
            if report_transient {
                self.emit_error(error);
            }
        })
    }

    /// The current access token, refreshed first when it expires within 30
    /// seconds or no bundle is stored.
    ///
    /// # Errors
    ///
    /// The errors of [`refresh`](Self::refresh), when a refresh is needed.
    pub async fn get_access_token(&self) -> Result<SecretString, OAuth2Error> {
        Ok(self.current_tokens().await?.access_token)
    }

    /// The headers that authorize one request with the current access
    /// token, refreshing first as [`get_access_token`](Self::get_access_token)
    /// does: `Authorization: Bearer`, or `Authorization: DPoP` and a `DPoP`
    /// proof for this method and URL when the token is DPoP-bound. A proof
    /// is good for one request, so call it for each.
    ///
    /// # Errors
    ///
    /// The errors of [`refresh`](Self::refresh) when a refresh is needed, and
    /// `server_error` when the token is DPoP-bound but the client has no
    /// DPoP key option.
    pub async fn get_authorization_headers(
        &self,
        method: &Method,
        url: &Url,
    ) -> Result<HeaderMap, OAuth2Error> {
        let tokens = self.current_tokens().await?;
        let mut headers = HeaderMap::new();
        let token = tokens.access_token.expose_secret();
        if tokens.token_type == TokenType::DPoP {
            headers.insert(AUTHORIZATION, header_value(&format!("DPoP {token}"))?);
            let proof = self.dpop_proof(method.as_str(), url, Some(token))?;
            headers.insert(DPOP, header_value(&proof)?);
        } else {
            headers.insert(AUTHORIZATION, header_value(&format!("Bearer {token}"))?);
        }
        Ok(headers)
    }

    async fn current_tokens(&self) -> Result<TokenBundle, OAuth2Error> {
        if let Some(tokens) = self.token_storage.get().await? {
            let fresh = tokens.access_token_expires_at.is_none_or(|expires_at| {
                expires_at
                    .checked_sub(REFRESH_SKEW)
                    .is_some_and(|refresh_at| refresh_at > self.clock.now())
            });
            if fresh {
                return Ok(tokens);
            }
        }
        let access_token = self.shared_refresh(true).await?;
        Ok(self
            .token_storage
            .get()
            .await?
            .unwrap_or_else(|| TokenBundle::new(access_token)))
    }

    fn dpop_key(&self) -> Result<Arc<DpopKey>, OAuth2Error> {
        if let Some(key) = &self.lock().dpop_key {
            return Ok(Arc::clone(key));
        }
        let key = Arc::new(DpopKey::generate()?);
        Ok(Arc::clone(self.lock().dpop_key.get_or_insert(key)))
    }

    fn dpop_proof(
        &self,
        method: &str,
        url: &Url,
        access_token: Option<&str>,
    ) -> Result<String, OAuth2Error> {
        if !self.dpop {
            return Err(OAuth2Error::new(
                ErrorCode::Server,
                "the stored access token is DPoP-bound but this client has no DPoP option",
            ));
        }
        let key = self.dpop_key()?;
        let nonce = self
            .lock()
            .dpop_nonces
            .get(&url.origin().ascii_serialization())
            .cloned();
        let mut claims = DpopProofClaims::new(method, url).with_clock(&*self.clock);
        if let Some(access_token) = access_token {
            claims = claims.with_access_token(access_token);
        }
        if let Some(nonce) = &nonce {
            claims = claims.with_nonce(nonce);
        }
        create_dpop_proof(&key, &claims)
    }

    fn record_dpop_nonce(&self, url: &Url, headers: &HeaderMap) {
        let nonce = headers
            .get(DPOP_NONCE)
            .and_then(|value| value.to_str().ok());
        let Some(nonce) = nonce.filter(|_| self.dpop) else {
            return;
        };
        let origin = url.origin().ascii_serialization();
        let mut state = self.lock();
        state.dpop_nonces.shift_remove(&origin);
        state.dpop_nonces.insert(origin, nonce.to_owned());
        if state.dpop_nonces.len() > MAX_DPOP_NONCE_ORIGINS {
            state.dpop_nonces.shift_remove_index(0);
        }
    }

    fn require_auth_request_storage(&self) -> Result<Arc<dyn AuthRequestStorage>, OAuth2Error> {
        self.auth_request_storage.clone().ok_or_else(|| {
            misconfigured(
                "starting or completing a sign-in needs auth-request storage: give the client \
                 storage every instance shares, give login and the exchange their own, or use \
                 MemoryAuthRequestStorage for one process and tests"
                    .to_owned(),
            )
        })
    }

    fn require_refresh_token_storage(&self) -> Result<(), OAuth2Error> {
        if self.refresh_token_storage.is_some() {
            return Ok(());
        }
        Err(misconfigured(
            "keeping the refresh token a sign-in returns needs refresh-token storage: give the \
             client storage that outlives the process, or MemoryRefreshTokenStorage for one \
             process and tests"
                .to_owned(),
        ))
    }

    async fn post_token(
        &self,
        mut body: Vec<(&'static str, String)>,
    ) -> Result<Map<String, Value>, OAuth2Error> {
        const WHAT: &str = "token endpoint";
        let endpoint = self.require_endpoint(Endpoint::Token).await?;
        let url = Url::parse(&endpoint).map_err(|error| {
            OAuth2Error::new(ErrorCode::Server, "the token endpoint is not a URL")
                .with_source(error)
        })?;
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, FORM);
        headers.insert(ACCEPT, JSON);
        match &self.client_secret {
            Some(secret) => {
                body.retain(|(name, _)| *name != "client_id");
                headers.insert(
                    AUTHORIZATION,
                    header_value(&encode_basic_auth(&self.client_id, secret.expose_secret()))?,
                );
            }
            None => {
                if !body.iter().any(|(name, _)| *name == "client_id") {
                    body.push(("client_id", self.client_id.clone()));
                }
            }
        }
        let body = Bytes::from(
            form_urlencoded::Serializer::new(String::new())
                .extend_pairs(&body)
                .finish(),
        );
        let mut retried = false;
        loop {
            let mut headers = headers.clone();
            if self.dpop {
                headers.insert(DPOP, header_value(&self.dpop_proof("POST", &url, None)?)?);
            }
            let mut request = Request::post(url.as_str())
                .body(body.clone())
                .map_err(|error| request_error(WHAT, error))?;
            *request.headers_mut() = headers;
            let result = match send_guarded(&*self.http, request, WHAT).await {
                Ok(response) => {
                    self.record_dpop_nonce(&url, response.headers());
                    receive_json(&response, WHAT)
                }
                Err(error) => Err(error),
            };
            match result {
                Err(error) if self.dpop && !retried && error.code() == ErrorCode::UseDpopNonce => {
                    retried = true;
                }
                Err(error) => return Err(error),
                Ok(response) => {
                    assert_token_response(&response, WHAT)?;
                    return Ok(response);
                }
            }
        }
    }

    async fn save_tokens(
        &self,
        response: &Map<String, Value>,
        version: u64,
        preserve_refresh_token: bool,
    ) -> Result<TokenBundle, OAuth2Error> {
        let _writing = self.session_writes.lock().await;
        let changed = || {
            OAuth2Error::new(
                ErrorCode::InvalidGrant,
                "session changed during token exchange",
            )
        };
        if version != self.session_version.load(Ordering::SeqCst) {
            return Err(changed());
        }
        let bundle = response_to_bundle(response, self.clock.now());
        self.token_storage.set(bundle.clone()).await?;
        if let Some(storage) = &self.refresh_token_storage {
            match string_field(response, "refresh_token") {
                Some(refresh_token) => storage.set(SecretString::from(refresh_token)).await?,
                None if !preserve_refresh_token => storage.clear().await?,
                None => {}
            }
        }
        if version != self.session_version.load(Ordering::SeqCst) {
            return Err(changed());
        }
        if !preserve_refresh_token {
            self.session_version.fetch_add(1, Ordering::SeqCst);
        }
        Ok(bundle)
    }

    async fn clear_session_unless_replaced(
        &self,
        presented: &SecretString,
        version: u64,
    ) -> Result<ClearOutcome, OAuth2Error> {
        let _writing = self.session_writes.lock().await;
        let stored = match &self.refresh_token_storage {
            Some(storage) => storage.get().await.ok().flatten(),
            None => None,
        };
        if version != self.session_version.load(Ordering::SeqCst) {
            return Ok(ClearOutcome::Superseded);
        }
        if let Some(stored) = stored
            && stored.expose_secret() != presented.expose_secret()
        {
            return Ok(ClearOutcome::Replaced(stored));
        }
        self.session_version.fetch_add(1, Ordering::SeqCst);
        self.token_storage.clear().await?;
        if let Some(storage) = &self.refresh_token_storage {
            storage.clear().await?;
        }
        if let Some(storage) = &self.auth_request_storage {
            storage.clear().await?;
        }
        Ok(ClearOutcome::Cleared)
    }

    fn emit_error(&self, error: &OAuth2Error) {
        self.events.emit(&ClientEvent::Error {
            error: error.clone(),
        });
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl fmt::Debug for DirectClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DirectClient")
            .field("client_id", &self.client_id)
            .field("confidential", &self.is_confidential())
            .field("issuer", &self.issuer)
            .field("dpop", &self.dpop)
            .finish_non_exhaustive()
    }
}

enum ClearOutcome {
    Superseded,
    Replaced(SecretString),
    Cleared,
}

struct CallbackParams(Vec<(String, String)>);

impl CallbackParams {
    fn parse(params: &str) -> Self {
        let params = params.strip_prefix('?').unwrap_or(params);
        Self(
            form_urlencoded::parse(params.as_bytes())
                .map(|(name, value)| (name.into_owned(), value.into_owned()))
                .collect(),
        )
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    fn get_all(&self, name: &str) -> Vec<&str> {
        self.0
            .iter()
            .filter(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
            .collect()
    }
}

fn misconfigured(description: String) -> OAuth2Error {
    OAuth2Error::new(ErrorCode::Server, description)
}

fn request_error(what: &str, error: http::Error) -> OAuth2Error {
    OAuth2Error::new(
        ErrorCode::Server,
        format!("could not build the request to the {what}"),
    )
    .with_source(error)
}

fn header_value(value: &str) -> Result<HeaderValue, OAuth2Error> {
    HeaderValue::from_str(value).map_err(|error| {
        OAuth2Error::new(ErrorCode::Server, "a header value is not valid").with_source(error)
    })
}

fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => domain == "localhost" || domain.ends_with(".localhost"),
        Some(Host::Ipv4(address)) => address.is_loopback(),
        Some(Host::Ipv6(address)) => address.is_loopback(),
        None => false,
    }
}

fn unsafe_endpoint_reason(value: &str, allow_insecure: bool) -> Option<&'static str> {
    let Ok(url) = Url::parse(value) else {
        return Some("is not an absolute URL");
    };
    match url.scheme() {
        "https" => None,
        "http" if allow_insecure || is_loopback_host(&url) => None,
        "http" => Some(
            "must use https; plain http is accepted for a loopback host only, or on a private \
             development or CI network with allow_insecure_endpoints",
        ),
        _ => Some("must use https (or plain http where the client accepts it)"),
    }
}

fn assert_safe_discovered_endpoints(
    metadata: &AuthorizationServerMetadata,
    allow_insecure: bool,
) -> Result<(), OAuth2Error> {
    let fields = [
        ("authorization_endpoint", &metadata.authorization_endpoint),
        ("token_endpoint", &metadata.token_endpoint),
        ("revocation_endpoint", &metadata.revocation_endpoint),
        ("introspection_endpoint", &metadata.introspection_endpoint),
        (
            "device_authorization_endpoint",
            &metadata.device_authorization_endpoint,
        ),
        ("userinfo_endpoint", &metadata.userinfo_endpoint),
        ("end_session_endpoint", &metadata.end_session_endpoint),
    ];
    for (field, value) in fields {
        let Some(value) = value.as_deref().filter(|value| !value.is_empty()) else {
            continue;
        };
        if let Some(reason) = unsafe_endpoint_reason(value, allow_insecure) {
            return Err(OAuth2Error::new(
                ErrorCode::Server,
                format!(
                    "the discovery document's {field} {:?} {reason}. None of the document was \
                     adopted.",
                    sanitize_provider_text(value)
                ),
            ));
        }
    }
    Ok(())
}

fn assert_issuer(document: &Map<String, Value>, issuer: &str) -> Result<(), OAuth2Error> {
    let reported = document
        .get("issuer")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty());
    let Some(reported) = reported else {
        return Err(OAuth2Error::new(
            ErrorCode::Server,
            "the discovery document reported no `issuer` (RFC 8414 section 3.3)",
        ));
    };
    if trim_slash(reported) != trim_slash(issuer) {
        return Err(OAuth2Error::new(
            ErrorCode::Server,
            format!(
                "the discovery document reported issuer \"{}\" but was fetched from \"{issuer}\" \
                 (RFC 8414 section 3.3); refusing metadata that names another provider's \
                 endpoints",
                sanitize_provider_text(reported)
            ),
        ));
    }
    Ok(())
}

fn trim_slash(url: &str) -> &str {
    url.strip_suffix('/').unwrap_or(url)
}

fn authorize_param_name_refusal(name: &str) -> Option<&'static str> {
    let well_formed = !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-');
    if !well_formed {
        return Some("malformed");
    }
    is_client_owned_param(name).then_some("owned")
}

fn is_client_owned_param(name: &str) -> bool {
    CLIENT_OWNED_AUTHORIZE_PARAMS
        .iter()
        .any(|owned| owned.eq_ignore_ascii_case(name))
}

fn assert_no_client_owned_params(
    params: &IndexMap<String, String>,
    option: &str,
) -> Result<(), OAuth2Error> {
    for name in params.keys() {
        match authorize_param_name_refusal(name) {
            Some("malformed") => {
                return Err(misconfigured(format!(
                    "{option} may not use {name:?} as an authorize parameter name: a name is \
                     letters, digits, `_` and `-` only, since an authorization server may fold \
                     other characters onto a name the client owns"
                )));
            }
            Some(_) => {
                return Err(misconfigured(format!(
                    "{option} may not set the authorize parameter {name:?}. The client owns {}: \
                     it mints or derives them for each sign-in. Use the scope and redirect URI \
                     options for those two.",
                    CLIENT_OWNED_AUTHORIZE_PARAMS.join(", ")
                )));
            }
            None => {}
        }
    }
    Ok(())
}

fn set_param(params: &mut Vec<(String, String)>, name: &str, value: &str) {
    let mut found = false;
    params.retain_mut(|(key, existing)| {
        if key != name {
            return true;
        }
        if found {
            return false;
        }
        found = true;
        value.clone_into(existing);
        true
    });
    if !found {
        params.push((name.to_owned(), value.to_owned()));
    }
}

fn with_origin(url: &str, origin: &str) -> Result<String, OAuth2Error> {
    let parse = |value: &str| {
        Url::parse(value).map_err(|error| {
            OAuth2Error::new(
                ErrorCode::Server,
                format!("{value:?} is not an absolute URL"),
            )
            .with_source(error)
        })
    };
    let url = parse(url)?;
    let origin = parse(origin)?;
    let moved = format!(
        "{}{}",
        origin.origin().ascii_serialization(),
        &url[Position::BeforePath..]
    );
    Ok(parse(&moved)?.into())
}

fn issuer_at_origin(issuer: &str, origin: &str) -> Option<String> {
    let issuer_origin = Url::parse(issuer).ok()?.origin().ascii_serialization();
    let origin = Url::parse(origin).ok()?.origin().ascii_serialization();
    Some(format!("{origin}{}", issuer.get(issuer_origin.len()..)?))
}

fn authorization_response_issuer_problem(
    received: &[&str],
    accepted: &[String],
    required: bool,
) -> Option<&'static str> {
    match received {
        [] if required => Some(
            "the authorization response is missing `iss`, which the issuer advertises with \
             `authorization_response_iss_parameter_supported` (RFC 9207 section 2.4)",
        ),
        [] => None,
        [iss] if accepted.iter().any(|accepted| accepted == iss) => None,
        [_] => Some(
            "the authorization response `iss` does not match the issuer the request was sent to \
             (RFC 9207 section 2.4)",
        ),
        _ => Some("the authorization response carries more than one `iss` (RFC 9207)"),
    }
}

fn string_field(object: &Map<String, Value>, name: &str) -> Option<String> {
    object
        .get(name)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

fn response_to_bundle(response: &Map<String, Value>, now: SystemTime) -> TokenBundle {
    let mut bundle = TokenBundle::new(string_field(response, "access_token").unwrap_or_default());
    bundle.token_type = match response.get("token_type").and_then(Value::as_str) {
        Some(token_type) if token_type.eq_ignore_ascii_case("dpop") => TokenType::DPoP,
        _ => TokenType::Bearer,
    };
    bundle.access_token_expires_at = response
        .get("expires_in")
        .and_then(Value::as_f64)
        .filter(|seconds| seconds.is_finite() && *seconds > 0.0)
        .and_then(|seconds| Duration::try_from_secs_f64(seconds).ok())
        .and_then(|lifetime| now.checked_add(lifetime));
    bundle.scope = string_field(response, "scope");
    bundle.id_token = string_field(response, "id_token").map(SecretString::from);
    bundle
}

#[cfg(test)]
mod tests;
