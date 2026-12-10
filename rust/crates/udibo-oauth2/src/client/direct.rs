//! [`DirectClient`], the OAuth 2.0 client that talks to the authorization
//! server itself and keeps the tokens it receives (RFC 6749, RFC 7636 PKCE,
//! RFC 8414 metadata, RFC 9207 `iss` and RFC 9449 DPoP).

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use futures_util::lock::Mutex as AsyncMutex;
use http::header::{
    ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderName, HeaderValue, LOCATION, WWW_AUTHENTICATE,
};
use http::{HeaderMap, Method, Request, StatusCode};
use indexmap::IndexMap;
use serde_json::{Map, Value};
use url::{Host, Position, Url, form_urlencoded};

use super::discovery_cache::{DEFAULT_DISCOVERY_TTL, DiscoveryCache, DiscoveryCacheEntry};
use super::dpop::{DpopKey, DpopProofClaims, create_dpop_proof};
use super::events::{ClientEvent, EventBus, LogoutReason, Subscription};
use super::http::{
    ReportedError, assert_field, assert_token_response, build_error, client_error,
    error_from_response, receive_json, sanitize_provider_text, send, send_guarded, send_within,
};
use super::id_token::{
    AzpPolicy, ID_TOKEN_CLOCK_TOLERANCE, IdTokenClaimRules, check_id_token_claims,
};
use super::id_token_keys::{ID_TOKEN_TYPES, IdTokenKeySet, IdTokenRejected, IdTokenRejectedKind};
use super::storage::{
    AuthRequestRecord, AuthRequestStorage, DEFAULT_AUTH_REQUEST_TTL, MemoryTokenStorage,
    RecordedMaxAge, RefreshTokenStorage, TokenBundle, TokenStorage,
};
use crate::basic_auth::encode_basic_auth;
use crate::clock::{Clock, SystemClock};
use crate::crypto::base64url_decode;
use crate::error::{ErrorCode, OAuth2Error};
use crate::models::{
    AuthorizationServerMetadata, DeviceAuthorizationResponse, IntrospectionResponse, TokenType,
};
use crate::pkce::{generate_code_challenge, generate_code_verifier, generate_state};
use crate::secret::SecretString;
use crate::transport::{HttpClient, HttpLimits};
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
    /// The issuer's JWKS (`jwks_uri`), the keys every `id_token` this client
    /// receives must be signed with. A client with an `authorization` or
    /// `device_authorization` endpoint needs this or
    /// [`DirectClientOptions::with_id_token_keys`] with fixed keys.
    pub jwks: Option<String>,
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

    /// Sets the JWKS URL (`jwks_uri`) ID tokens are verified against.
    #[must_use]
    pub fn with_jwks(mut self, url: impl Into<String>) -> Self {
        self.jwks = Some(url.into());
        self
    }

    fn named(&self) -> [(&'static str, Option<&String>); 8] {
        [
            ("authorization", self.authorization.as_ref()),
            ("token", self.token.as_ref()),
            ("revocation", self.revocation.as_ref()),
            ("introspection", self.introspection.as_ref()),
            ("device_authorization", self.device_authorization.as_ref()),
            ("user_info", self.user_info.as_ref()),
            ("end_session", self.end_session.as_ref()),
            ("jwks", self.jwks.as_ref()),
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
            (&mut self.jwks, &metadata.jwks_uri),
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
    Revocation,
    Introspection,
    DeviceAuthorization,
    UserInfo,
    EndSession,
    Jwks,
}

impl Endpoint {
    fn name(self) -> &'static str {
        match self {
            Self::Authorization => "authorization",
            Self::Token => "token",
            Self::Revocation => "revocation",
            Self::Introspection => "introspection",
            Self::DeviceAuthorization => "device authorization",
            Self::UserInfo => "userinfo",
            Self::EndSession => "end-session",
            Self::Jwks => "JWKS",
        }
    }

    fn get(self, endpoints: &AuthorizationServerEndpoints) -> Option<String> {
        match self {
            Self::Authorization => endpoints.authorization.clone(),
            Self::Token => endpoints.token.clone(),
            Self::Revocation => endpoints.revocation.clone(),
            Self::Introspection => endpoints.introspection.clone(),
            Self::DeviceAuthorization => endpoints.device_authorization.clone(),
            Self::UserInfo => endpoints.user_info.clone(),
            Self::EndSession => endpoints.end_session.clone(),
            Self::Jwks => endpoints.jwks.clone(),
        }
    }
}

/// How a confidential [`DirectClient`] sends its secret to the token,
/// revocation, introspection and device authorization endpoints (RFC 6749
/// section 2.3.1). Match the method the client is registered for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum TokenEndpointAuthMethod {
    /// HTTP Basic (`client_secret_basic`).
    #[default]
    ClientSecretBasic,
    /// `client_id` and `client_secret` in the form body
    /// (`client_secret_post`).
    ClientSecretPost,
}

impl TokenEndpointAuthMethod {
    /// The RFC 7591 name: `client_secret_basic` or `client_secret_post`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ClientSecretBasic => "client_secret_basic",
            Self::ClientSecretPost => "client_secret_post",
        }
    }
}

/// How to build a [`DirectClient`].
///
/// Give it an `issuer`, whose discovery document names the endpoints, or
/// explicit `endpoints`; not both. With a `client_secret` it is a
/// confidential client that authenticates with HTTP Basic, or with the
/// secret in the body under [`TokenEndpointAuthMethod::ClientSecretPost`];
/// without one it is a public client that sends `client_id` in the body.
#[must_use]
pub struct DirectClientOptions {
    client_id: String,
    http: Arc<dyn HttpClient>,
    client_secret: Option<SecretString>,
    token_endpoint_auth_method: Option<TokenEndpointAuthMethod>,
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
    expected_issuer: Option<String>,
    id_token_keys: Option<Arc<IdTokenKeySet>>,
    id_token_azp: AzpPolicy,
    id_token_clock_tolerance: Duration,
}

impl DirectClientOptions {
    /// Options for the client registered as `client_id`, sending its
    /// requests through `http`.
    pub fn new(client_id: impl Into<String>, http: Arc<dyn HttpClient>) -> Self {
        Self {
            client_id: client_id.into(),
            http,
            client_secret: None,
            token_endpoint_auth_method: None,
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
            expected_issuer: None,
            id_token_keys: None,
            id_token_azp: AzpPolicy::Conditional,
            id_token_clock_tolerance: ID_TOKEN_CLOCK_TOLERANCE,
        }
    }

    /// Makes this a confidential client that authenticates with
    /// `client_secret`. An empty secret is refused by [`DirectClient::new`].
    pub fn with_client_secret(mut self, client_secret: impl Into<SecretString>) -> Self {
        self.client_secret = Some(client_secret.into());
        self
    }

    /// How the client sends its secret; HTTP Basic unless set. Needs a
    /// [`client_secret`](Self::with_client_secret): [`DirectClient::new`]
    /// refuses it for a public client, which sends only its `client_id`.
    pub fn with_token_endpoint_auth_method(mut self, method: TokenEndpointAuthMethod) -> Self {
        self.token_endpoint_auth_method = Some(method);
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

    /// The issuer an ID token's `iss` must equal, for a client built with
    /// [`with_endpoints`](Self::with_endpoints). A client with an
    /// [`issuer`](Self::with_issuer) takes it from the discovery document
    /// instead, and [`DirectClient::new`] refuses both. An empty issuer is
    /// refused.
    pub fn with_expected_issuer(mut self, issuer: impl Into<String>) -> Self {
        self.expected_issuer = Some(issuer.into());
        self
    }

    /// Verifies ID token signatures with `keys`: fixed keys from
    /// [`IdTokenKeySet::from_jwks`], or a set that fetches the discovered or
    /// configured `jwks_uri`, shared with other code that verifies the same
    /// issuer's tokens so the JWKS is fetched once. The set's algorithms are
    /// the ones accepted, narrowed to the metadata's
    /// `id_token_signing_alg_values_supported` when it lists them. Without
    /// it the client fetches the `jwks_uri` itself and accepts
    /// [`DEFAULT_ID_TOKEN_ALGORITHMS`](super::DEFAULT_ID_TOKEN_ALGORITHMS).
    pub fn with_id_token_keys(mut self, keys: Arc<IdTokenKeySet>) -> Self {
        self.id_token_keys = Some(keys);
        self
    }

    /// How an ID token's `azp` is checked; [`AzpPolicy::Conditional`]
    /// unless set.
    pub fn with_id_token_azp(mut self, azp: AzpPolicy) -> Self {
        self.id_token_azp = azp;
        self
    }

    /// The clock-skew allowance on an ID token's `exp`, `iat` and `nbf`;
    /// [`ID_TOKEN_CLOCK_TOLERANCE`] unless set.
    pub fn with_id_token_clock_tolerance(mut self, tolerance: Duration) -> Self {
        self.id_token_clock_tolerance = tolerance;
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

/// Who a verified back-channel `logout_token` says to sign out: the
/// subject, the provider session, or both. [`DirectClient::verify_logout_token`]
/// sets at least one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LogoutTokenSubject {
    /// The `sub` claim: every session of this subject when `sid` is absent.
    pub sub: Option<String>,
    /// The `sid` claim: only the session with this provider session id.
    pub sid: Option<String>,
}

/// Options for [`DirectClient::exchange_refresh_token`].
#[derive(Clone, Debug, Default)]
#[must_use]
pub struct RefreshExchangeOptions {
    origin: Option<String>,
    id_token: Option<SecretString>,
}

impl RefreshExchangeOptions {
    /// No options.
    pub fn new() -> Self {
        Self::default()
    }

    /// The origin the session signed in at, when
    /// [`LoginOptions::with_origin`] moved it: an `id_token` whose `iss` is
    /// the issuer at that origin is accepted as well as the issuer.
    pub fn with_origin(mut self, origin: impl Into<String>) -> Self {
        self.origin = Some(origin.into());
        self
    }

    /// The session's current ID token: a refreshed `id_token` must keep its
    /// `iss` and `sub` (OpenID Connect Core 1.0 §12.2).
    pub fn with_id_token(mut self, id_token: impl Into<SecretString>) -> Self {
        self.id_token = Some(id_token.into());
        self
    }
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
    pub max_age: RecordedMaxAge,
    /// [`AuthRequestRecord::scope_forwarded`] as recorded at login.
    pub scope_forwarded: Option<bool>,
    /// [`AuthRequestRecord::replaces_session`] as recorded at login.
    pub replaces_session: Option<SecretString>,
    /// The token endpoint's response as it arrived.
    pub raw: Map<String, Value>,
}

/// The claims the userinfo endpoint or an ID token carries.
pub type UserInfoClaims = Map<String, Value>;

/// What [`DirectClient::introspect`] returns; check `active`.
pub type IntrospectionResult = IntrospectionResponse;

/// Waits for a duration, for [`DirectClient::poll_device_token`]: the
/// crate has no async runtime of its own, so the caller supplies its timer.
pub type Sleep = Arc<dyn Fn(Duration) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

const DEFAULT_DEVICE_POLL_LIFETIME: Duration = Duration::from_secs(30 * 60);

/// Options for [`DirectClient::poll_device_token`].
///
/// To cancel polling, drop the future.
#[derive(Clone)]
#[must_use]
pub struct PollDeviceTokenOptions {
    interval: Option<u64>,
    expires_at: Option<SystemTime>,
    sleep: Sleep,
}

impl PollDeviceTokenOptions {
    /// Polls with `sleep` as the timer between attempts, such as
    /// `|delay| tokio::time::sleep(delay)`.
    pub fn new<F>(sleep: impl Fn(Duration) -> F + Send + Sync + 'static) -> Self
    where
        F: Future<Output = ()> + Send + 'static,
    {
        Self {
            interval: None,
            expires_at: None,
            sleep: Arc::new(move |delay| Box::pin(sleep(delay))),
        }
    }

    /// Waits at least `seconds` between polls, as the device authorization
    /// response's `interval` says. Defaults to RFC 8628's 5; at least 1.
    pub fn with_interval(mut self, seconds: u64) -> Self {
        self.interval = Some(seconds);
        self
    }

    /// Gives up at `expires_at`, from the response's `expires_in`. Without
    /// it, polling gives up 30 minutes after it starts.
    pub fn with_expires_at(mut self, expires_at: SystemTime) -> Self {
        self.expires_at = Some(expires_at);
        self
    }
}

impl fmt::Debug for PollDeviceTokenOptions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PollDeviceTokenOptions")
            .field("interval", &self.interval)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Options for [`DirectClient::logout`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[must_use]
pub struct LogoutOptions {
    return_to: Option<String>,
}

impl LogoutOptions {
    /// No options.
    pub fn new() -> Self {
        Self::default()
    }

    /// Where the end-session endpoint returns the user, sent as
    /// `post_logout_redirect_uri`.
    pub fn with_return_to(mut self, return_to: impl Into<String>) -> Self {
        self.return_to = Some(return_to.into());
        self
    }
}

/// What [`DirectClient::logout`] returns.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct LogoutRedirect {
    /// The end-session URL to send the user to, to end the authorization
    /// server's own session; `None` when sign-out finished locally.
    pub url: Option<String>,
}

/// Who is signed in, as the client sees it.
#[derive(Clone, Debug, Default, PartialEq)]
#[non_exhaustive]
pub struct SessionState {
    /// Whether a session is active.
    pub is_authenticated: bool,
    /// The user's claims, when known.
    pub user: Option<UserInfoClaims>,
    /// Seconds until the access token expires, when known; schedule
    /// [`DirectClient::renew_session`] before then.
    pub session_expires_in: Option<u64>,
    /// A URL that ends the session; always `None` for a [`DirectClient`],
    /// which signs out with [`DirectClient::logout`].
    pub logout_url: Option<String>,
}

impl SessionState {
    /// The signed-out state.
    #[must_use]
    pub fn signed_out() -> Self {
        Self::default()
    }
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
///                 .with_token("https://auth.example/token")
///                 .with_jwks("https://auth.example/jwks"),
///         )
///         .with_expected_issuer("https://auth.example")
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
    token_endpoint_auth_method: TokenEndpointAuthMethod,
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
    expected_issuer: Option<String>,
    id_token_keys: Arc<IdTokenKeySet>,
    has_id_token_key_source: bool,
    id_token_azp: AzpPolicy,
    id_token_clock_tolerance: Duration,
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
        if options.client_secret.is_none() && options.token_endpoint_auth_method.is_some() {
            return Err(misconfigured(
                "token_endpoint_auth_method needs a client secret; a public client sends only \
                 its client_id"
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
        assert_id_token_settings(&options)?;
        let has_id_token_key_source = options.issuer.is_some()
            || options.id_token_keys.is_some()
            || options
                .endpoints
                .as_ref()
                .is_some_and(|endpoints| endpoints.jwks.is_some());
        let id_token_keys = options.id_token_keys.unwrap_or_else(|| {
            Arc::new(
                IdTokenKeySet::new(Arc::clone(&options.http))
                    .with_clock(Arc::clone(&options.clock)),
            )
        });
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
            token_endpoint_auth_method: options.token_endpoint_auth_method.unwrap_or_default(),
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
            expected_issuer: options.expected_issuer,
            id_token_keys,
            has_id_token_key_source,
            id_token_azp: options.id_token_azp,
            id_token_clock_tolerance: options.id_token_clock_tolerance,
        })
    }

    /// Whether this client can verify the ID tokens it receives: it has an
    /// issuer (whose discovery names the `jwks_uri`), a configured
    /// [`AuthorizationServerEndpoints::jwks`], or
    /// [`DirectClientOptions::with_id_token_keys`]. A client that cannot
    /// refuses every token response carrying an `id_token`.
    pub fn verifies_id_tokens(&self) -> bool {
        self.has_id_token_key_source
    }

    /// Verifies an OpenID Connect ID token from this client's authorization
    /// server and returns its claims: the signature against the server's
    /// keys, with an algorithm this client accepts and the metadata lists,
    /// then OpenID Connect Core 1.0 §3.1.3.7's `iss`, `aud`, `azp`, `exp`,
    /// `iat` and `nbf`. The `nonce` is not checked. Every token response is
    /// already held to this; call it for an ID token from any other source.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # async fn run(client: &udibo_oauth2::client::DirectClient, id_token: &str) {
    /// let claims = client.verify_id_token(id_token).await.unwrap();
    /// println!("signed in as {:?}", claims.get("sub"));
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// `server_error` when the token does not verify, the client has no key
    /// source, or the keys cannot be fetched. The reason is the error's
    /// source, an [`IdTokenRejected`]; nothing from the token or the key
    /// response is in the error's description.
    pub async fn verify_id_token(&self, id_token: &str) -> Result<UserInfoClaims, OAuth2Error> {
        self.verify_id_token_with(&Value::String(id_token.to_owned()), None, None)
            .await
    }

    async fn verify_id_token_with(
        &self,
        id_token: &Value,
        origin: Option<&str>,
        original: Option<&str>,
    ) -> Result<Map<String, Value>, OAuth2Error> {
        let Some(id_token) = id_token.as_str() else {
            return Err(id_token_refused(IdTokenRejected::new(
                "the id_token is not a string",
            )));
        };
        let (claims, issuer) = self
            .verified_claims(id_token, ID_TOKEN_TYPES, id_token_refused)
            .await?;
        let moved = origin.and_then(|origin| issuer_at_origin(&issuer, origin));
        let issuers: Vec<String> = std::iter::once(issuer).chain(moved).collect();
        let original_claims = original.map(|original| decode_payload(original).unwrap_or_default());
        let mut rules = IdTokenClaimRules::new(&issuers, &self.client_id, self.clock.now())
            .with_azp(self.id_token_azp)
            .with_leeway(self.id_token_clock_tolerance);
        if let Some(original) = &original_claims {
            rules = rules.with_original(original);
        }
        check_id_token_claims(&claims, &rules).map_err(id_token_refused)?;
        Ok(claims)
    }

    /// Verifies an OpenID Connect Back-Channel Logout `logout_token` with the
    /// same keys and algorithms this client verifies ID tokens with: its
    /// signature (a `typ` of `JWT` or `logout+jwt` when present), then `iss`,
    /// `aud`, `iat`, `exp` and `nbf` with [`ID_TOKEN_CLOCK_TOLERANCE`], the
    /// back-channel logout `events` member, a `jti`, no `nonce`, and a `sub`
    /// or `sid` (Back-Channel Logout 1.0 §2.6). It does not detect replay:
    /// record each `jti` after it verifies when a repeat must be refused.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # async fn run(client: &udibo_oauth2::client::DirectClient, logout_token: &str) {
    /// let subject = client.verify_logout_token(logout_token).await.unwrap();
    /// println!("sign out {:?} {:?}", subject.sub, subject.sid);
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// `server_error` when the token does not verify or a rule fails, the
    /// client has no key source, or the keys cannot be fetched. The reason
    /// is the error's source, an [`IdTokenRejected`]; nothing from the token
    /// is in the error's description.
    pub async fn verify_logout_token(
        &self,
        logout_token: &str,
    ) -> Result<LogoutTokenSubject, OAuth2Error> {
        let (claims, issuer) = self
            .verified_claims(logout_token, LOGOUT_TOKEN_TYPES, logout_token_refused)
            .await?;
        let rules = IdTokenClaimRules::new(
            std::slice::from_ref(&issuer),
            &self.client_id,
            self.clock.now(),
        )
        .with_azp(AzpPolicy::Ignore)
        .with_leeway(ID_TOKEN_CLOCK_TOLERANCE);
        check_id_token_claims(&claims, &rules).map_err(logout_token_refused)?;
        let refuse = |reason: &str| logout_token_refused(IdTokenRejected::new(reason));
        let event = claims
            .get("events")
            .and_then(Value::as_object)
            .and_then(|events| events.get(BACKCHANNEL_LOGOUT_EVENT));
        match event {
            None => return Err(refuse("the events claim has no back-channel logout member")),
            Some(Value::Object(_)) => {}
            Some(_) => return Err(refuse("the back-channel logout event is not an object")),
        }
        if claims.contains_key("nonce") {
            return Err(refuse("a logout_token carries no nonce"));
        }
        if !claims
            .get("jti")
            .and_then(Value::as_str)
            .is_some_and(|jti| !jti.is_empty())
        {
            return Err(refuse("the logout_token has no jti"));
        }
        let text = |name: &str| -> Result<Option<String>, OAuth2Error> {
            match claims.get(name) {
                None => Ok(None),
                Some(Value::String(value)) if !value.is_empty() => Ok(Some(value.clone())),
                Some(_) => Err(refuse(&format!(
                    "the {name} claim is not a non-empty string"
                ))),
            }
        };
        let subject = LogoutTokenSubject {
            sub: text("sub")?,
            sid: text("sid")?,
        };
        if subject.sub.is_none() && subject.sid.is_none() {
            return Err(refuse("the logout_token names neither sub nor sid"));
        }
        Ok(subject)
    }

    async fn verified_claims(
        &self,
        token: &str,
        types: &[&str],
        refused: fn(IdTokenRejected) -> OAuth2Error,
    ) -> Result<(Map<String, Value>, String), OAuth2Error> {
        if !self.has_id_token_key_source {
            return Err(refused(IdTokenRejected::with_kind(
                IdTokenRejectedKind::NoKeySource,
                "this client has no key source for ID tokens; set endpoints.jwks or \
                 id_token_keys",
            )));
        }
        let _ = self.endpoint(Endpoint::Token).await;
        let metadata = self.lock().metadata.clone();
        let offered = metadata
            .as_ref()
            .and_then(|metadata| metadata.id_token_signing_alg_values_supported.as_ref());
        let allowed = |alg: &str| {
            self.id_token_keys
                .algorithms()
                .iter()
                .any(|accepted| accepted == alg)
                && offered.is_none_or(|offered| offered.iter().any(|listed| listed == alg))
        };
        if !jws_header_alg(token).is_some_and(|alg| allowed(&alg)) {
            return Err(refused(IdTokenRejected::new(
                "the token's alg is not allowed",
            )));
        }
        let jwks_uri = if self.id_token_keys.is_fixed() {
            None
        } else {
            let Some(uri) = self.endpoint(Endpoint::Jwks).await? else {
                return Err(refused(IdTokenRejected::with_kind(
                    IdTokenRejectedKind::NoKeySource,
                    "the authorization server publishes no jwks_uri",
                )));
            };
            Some(uri)
        };
        let (claims, _) = self
            .id_token_keys
            .verify_typed(jwks_uri.as_deref(), token, types)
            .await
            .map_err(refused)?;
        let Some(issuer) = metadata
            .as_ref()
            .map(|metadata| metadata.issuer.clone())
            .or_else(|| self.issuer.clone())
            .or_else(|| self.expected_issuer.clone())
        else {
            return Err(refused(IdTokenRejected::new(
                "no issuer is known to check the token against",
            )));
        };
        Ok((claims, issuer))
    }

    /// Calls `listener` with every [`ClientEvent`] this client emits, while
    /// the returned [`Subscription`] is held (see [`Subscription::detach`]).
    pub fn subscribe(
        &self,
        listener: impl Fn(&ClientEvent) + Send + Sync + 'static,
    ) -> Subscription {
        self.events.subscribe(listener)
    }

    /// Whether the client has a secret, which it sends as its
    /// [`TokenEndpointAuthMethod`] says.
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
    /// `/.well-known/openid-configuration`, following up to 10 redirects
    /// that stay within the issuer's origin (the request carries no
    /// credential, and a redirect elsewhere is refused). Concurrent calls share one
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
            return Err(client_error(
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
            client_error(ErrorCode::Server, "the issuer is not a URL").with_source(error)
        })?;
        let mut last_error = None;
        for path in [
            ".well-known/oauth-authorization-server",
            ".well-known/openid-configuration",
        ] {
            let attempt = match base.join(path) {
                Ok(url) => self.fetch_document(url, issuer).await,
                Err(error) => Err(client_error(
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
        Err(last_error.unwrap_or_else(|| client_error(ErrorCode::Server, "discovery failed")))
    }

    async fn fetch_document(
        &self,
        mut url: Url,
        issuer: &str,
    ) -> Result<AuthorizationServerMetadata, OAuth2Error> {
        const WHAT: &str = "discovery endpoint";
        let origin = url.origin();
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
                .and_then(|location| url.join(location).ok())
                .filter(|next| next.origin() == origin);
            match location {
                Some(next) if redirects < MAX_DISCOVERY_REDIRECTS => {
                    url = next;
                    redirects += 1;
                }
                _ => {
                    return Err(client_error(
                        ErrorCode::Server,
                        format!(
                            "the {WHAT} answered with a redirect (HTTP {}) the client could not \
                             follow: discovery follows a redirect only within the issuer's origin",
                            response.status().as_u16()
                        ),
                    ));
                }
            }
        };
        let document = receive_json(&response, WHAT)?;
        assert_issuer(&document, issuer)?;
        serde_json::from_value(Value::Object(document)).map_err(|error| {
            client_error(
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
            client_error(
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
            client_error(ErrorCode::Server, "the authorization endpoint is not a URL")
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
            .ok_or_else(|| client_error(ErrorCode::InvalidRequest, "callback missing `code`"))?;
        let state = params
            .get("state")
            .filter(|value| !value.is_empty())
            .ok_or_else(|| client_error(ErrorCode::InvalidRequest, "callback missing `state`"))?;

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

    /// The refusal of the response's `iss`, or `None`; `Err` when the
    /// check itself could not run, such as a failed discovery.
    #[cfg(feature = "bff")]
    pub(crate) async fn issuer_refusal_of(
        &self,
        params: &str,
        origin: Option<&str>,
    ) -> Result<Option<OAuth2Error>, OAuth2Error> {
        self.issuer_refusal(&CallbackParams::parse(params), origin)
            .await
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
        Ok(problem.map(|problem| client_error(ErrorCode::InvalidRequest, problem)))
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
    /// - `server_error` when the response carries an `id_token` that does
    ///   not pass [`verify_id_token`](Self::verify_id_token) (its `iss` may
    ///   also be the issuer at the options' origin), or, after a refresh,
    ///   does not keep the options' ID token's `iss` and `sub`.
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
            .ok_or_else(|| client_error(ErrorCode::InvalidGrant, "unknown state parameter"))?;
        if let Some(ttl) = self.auth_request_ttl {
            let age = self
                .clock
                .now()
                .duration_since(record.created_at)
                .unwrap_or_default();
            if age > ttl {
                return Err(client_error(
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
        let raw = self
            .post_token(body, options.origin.as_deref(), None)
            .await?;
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
    /// - `temporarily_unavailable` when the token endpoint cannot be reached.
    /// - The error the token endpoint returned.
    /// - `server_error` when the response carries an `id_token` that does
    ///   not pass [`verify_id_token`](Self::verify_id_token) (its `iss` may
    ///   also be the issuer at the options' origin), or, after a refresh,
    ///   does not keep the options' ID token's `iss` and `sub`.
    pub async fn exchange_refresh_token(
        &self,
        refresh_token: &str,
        options: &RefreshExchangeOptions,
    ) -> Result<ExchangeResult, OAuth2Error> {
        let raw = self
            .post_token(
                vec![
                    ("grant_type", "refresh_token".to_owned()),
                    ("refresh_token", refresh_token.to_owned()),
                ],
                options.origin.as_deref(),
                options.id_token.as_ref().map(SecretString::expose_secret),
            )
            .await?;
        Ok(ExchangeResult {
            tokens: response_to_bundle(&raw, self.clock.now()),
            refresh_token: string_field(&raw, "refresh_token").map(SecretString::from),
            return_to: None,
            max_age: RecordedMaxAge::NotRecorded,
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
            return Err(client_error(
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
        let raw = self.post_token(body, None, None).await?;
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
        let (version, refresh_token, revives_empty_bundle, original_id_token) = {
            let _writing = self.session_writes.lock().await;
            let version = self.session_version.load(Ordering::SeqCst);
            let refresh_token = self.read_refresh_token(report_transient).await?;
            let bundle = self.token_storage.get().await.ok();
            let revives = matches!(&bundle, Some(None))
                || matches!(&bundle, Some(Some(tokens)) if tokens.access_token.is_empty());
            let original = bundle.flatten().and_then(|tokens| tokens.id_token);
            (version, refresh_token, revives, original)
        };
        let session_changed =
            || client_error(ErrorCode::InvalidGrant, "session changed during refresh");
        if version != self.session_version.load(Ordering::SeqCst) {
            return Err(session_changed());
        }
        let Some(mut presented) = refresh_token else {
            return Err(client_error(
                ErrorCode::InvalidGrant,
                "no refresh token available",
            ));
        };
        let mut retried = false;
        loop {
            let attempt = async {
                let raw = self
                    .post_token(
                        vec![
                            ("grant_type", "refresh_token".to_owned()),
                            ("refresh_token", presented.expose_secret().to_owned()),
                        ],
                        None,
                        original_id_token.as_ref().map(SecretString::expose_secret),
                    )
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
        storage
            .get()
            .await
            .map_err(OAuth2Error::from)
            .inspect_err(|error| {
                if report_transient {
                    self.emit_error(error);
                }
            })
    }

    /// Starts the device authorization flow (RFC 8628 section 3.1) for a
    /// device without a browser. Show the response's `user_code` and
    /// `verification_uri`, then pass `device_code` to
    /// [`poll_device_token`](Self::poll_device_token). `scope` overrides the
    /// client's default.
    ///
    /// # Errors
    ///
    /// - `server_error` when the client has no refresh-token storage or no
    ///   device authorization endpoint, or the response has no `device_code`.
    /// - `temporarily_unavailable` when the endpoint cannot be reached.
    /// - The error the endpoint returned.
    pub async fn start_device_authorization(
        &self,
        scope: Option<&str>,
    ) -> Result<DeviceAuthorizationResponse, OAuth2Error> {
        const WHAT: &str = "device authorization endpoint";
        self.require_refresh_token_storage()?;
        let mut body = vec![("client_id", self.client_id.clone())];
        if let Some(scope) = scope
            .or(self.scope.as_deref())
            .filter(|value| !value.is_empty())
        {
            body.push(("scope", scope.to_owned()));
        }
        let response = self
            .post_form(Endpoint::DeviceAuthorization, body, WHAT)
            .await?;
        let grant = receive_json(&response, WHAT)?;
        assert_field(&grant, "device_code", WHAT)?;
        serde_json::from_value(Value::Object(grant)).map_err(|error| {
            client_error(
                ErrorCode::Server,
                "the device authorization endpoint returned a response without a user code, \
                 verification URI or lifetime",
            )
            .with_source(error)
        })
    }

    /// Polls the token endpoint with a device code (RFC 8628 section 3.4)
    /// until the user approves, then stores the tokens and emits
    /// [`ClientEvent::Authenticated`]. `authorization_pending` waits the
    /// interval and polls again; `slow_down` adds 5 seconds to it first.
    ///
    /// # Errors
    ///
    /// - `server_error` when the client has no refresh-token storage.
    /// - `invalid_grant` when the options' expiry, or 30 minutes when none is
    ///   set, passes first.
    /// - `access_denied` when the user declines, `expired_token` when the
    ///   server reports the code expired, or any other error the token
    ///   endpoint returns.
    /// - `temporarily_unavailable` when the token endpoint cannot be
    ///   reached; polling stops.
    pub async fn poll_device_token(
        &self,
        device_code: &str,
        options: &PollDeviceTokenOptions,
    ) -> Result<TokenBundle, OAuth2Error> {
        self.require_refresh_token_storage()?;
        let version = self.session_version.fetch_add(1, Ordering::SeqCst) + 1;
        let mut interval = options.interval.unwrap_or(5).max(1);
        let deadline = options
            .expires_at
            .unwrap_or_else(|| self.clock.now() + DEFAULT_DEVICE_POLL_LIFETIME);
        loop {
            if self.clock.now() >= deadline {
                return Err(client_error(
                    ErrorCode::InvalidGrant,
                    "device code expired before authorization",
                ));
            }
            let attempt = self
                .post_token(
                    vec![
                        (
                            "grant_type",
                            "urn:ietf:params:oauth:grant-type:device_code".to_owned(),
                        ),
                        ("device_code", device_code.to_owned()),
                        ("client_id", self.client_id.clone()),
                    ],
                    None,
                    None,
                )
                .await;
            match attempt {
                Ok(raw) => {
                    let tokens = self.save_tokens(&raw, version, false).await?;
                    self.events.emit(&ClientEvent::Authenticated {
                        tokens: tokens.clone(),
                    });
                    return Ok(tokens);
                }
                Err(error) if error.code() == ErrorCode::AuthorizationPending => {}
                Err(error) if error.code() == ErrorCode::SlowDown => interval += 5,
                Err(error) => return Err(error),
            }
            (options.sleep)(Duration::from_secs(interval)).await;
        }
    }

    /// Asks the introspection endpoint (RFC 7662) whether `token` is active
    /// and what it carries. `token_type_hint` (`access_token` or
    /// `refresh_token`) tells the server which kind to look up first.
    ///
    /// # Errors
    ///
    /// - `unauthorized_client` for a public client: RFC 7662 needs an
    ///   authenticated caller.
    /// - `server_error` when no introspection endpoint is configured or the
    ///   response is not an introspection response.
    /// - `temporarily_unavailable` when the endpoint cannot be reached.
    /// - The error the endpoint returned.
    pub async fn introspect(
        &self,
        token: &str,
        token_type_hint: Option<&str>,
    ) -> Result<IntrospectionResult, OAuth2Error> {
        const WHAT: &str = "introspection endpoint";
        if !self.is_confidential() {
            return Err(client_error(
                ErrorCode::UnauthorizedClient,
                "introspection needs a confidential client (RFC 7662); give the client a secret",
            ));
        }
        let response = self
            .post_form(
                Endpoint::Introspection,
                token_form(token, token_type_hint),
                WHAT,
            )
            .await?;
        let result = receive_json(&response, WHAT)?;
        serde_json::from_value(Value::Object(result)).map_err(|error| {
            client_error(
                ErrorCode::Server,
                "the introspection endpoint returned a response without `active`",
            )
            .with_source(error)
        })
    }

    /// Revokes `token` at the revocation endpoint (RFC 7009). It leaves this
    /// client's storage alone; [`logout`](Self::logout) does both.
    ///
    /// # Errors
    ///
    /// - `server_error` when no revocation endpoint is configured.
    /// - `temporarily_unavailable` when the endpoint cannot be reached.
    /// - The error the endpoint returned.
    pub async fn revoke(
        &self,
        token: &str,
        token_type_hint: Option<&str>,
    ) -> Result<(), OAuth2Error> {
        const WHAT: &str = "revocation endpoint";
        let response = self
            .post_form(
                Endpoint::Revocation,
                token_form(token, token_type_hint),
                WHAT,
            )
            .await?;
        if response.status().is_success() {
            Ok(())
        } else {
            Err(error_from_response(&response, WHAT))
        }
    }

    /// Fetches the OpenID Connect userinfo endpoint with the current access
    /// token, refreshing it first when it is about to expire. A DPoP-bound
    /// token that the server answers with a nonce challenge is retried once
    /// with the nonce.
    ///
    /// # Errors
    ///
    /// - `server_error` when no userinfo endpoint is configured.
    /// - The errors of [`refresh`](Self::refresh) when a refresh is needed.
    /// - `temporarily_unavailable` when the endpoint cannot be reached.
    /// - The error the endpoint returned.
    /// - `server_error` when an ID token is stored and the response's `sub`
    ///   is not the ID token's (OpenID Connect Core 1.0 §5.3.2).
    pub async fn get_user_info(&self) -> Result<UserInfoClaims, OAuth2Error> {
        self.fetch_user_info(true).await
    }

    async fn fetch_user_info(&self, report_transient: bool) -> Result<UserInfoClaims, OAuth2Error> {
        const WHAT: &str = "userinfo endpoint";
        let endpoint = self.require_endpoint(Endpoint::UserInfo).await?;
        let url = Url::parse(&endpoint).map_err(|error| {
            client_error(ErrorCode::Server, "the userinfo endpoint is not a URL").with_source(error)
        })?;
        let tokens = self.current_tokens(report_transient).await?;
        let mut retried = false;
        loop {
            let mut headers = self.authorization_headers(&tokens, &Method::GET, &url)?;
            headers.insert(ACCEPT, JSON);
            let mut request = Request::get(url.as_str())
                .body(Bytes::new())
                .map_err(|error| request_error(WHAT, error))?;
            *request.headers_mut() = headers;
            let response = send_guarded(&*self.http, request, WHAT).await?;
            self.record_dpop_nonce(&url, response.headers());
            if tokens.token_type == TokenType::DPoP && !retried && asks_for_dpop_nonce(&response) {
                retried = true;
                continue;
            }
            let claims: UserInfoClaims = receive_json(&response, WHAT)?;
            if let Some(id_token) = &tokens.id_token {
                let expected = self.decode_id_token(id_token.expose_secret())?;
                if expected.get("sub").is_none() || claims.get("sub") != expected.get("sub") {
                    return Err(client_error(
                        ErrorCode::Server,
                        "the userinfo response's sub does not match the ID token's",
                    ));
                }
            }
            return Ok(claims);
        }
    }

    /// Decodes an OpenID Connect ID token's payload. **Does not verify**
    /// anything: not the signature, `iss`, `aud`, `exp` or `nonce`.
    ///
    /// Use it only on an ID token this client already holds, as
    /// [`get_user`](Self::get_user) does: every token response is refused
    /// unless its `id_token` passes [`verify_id_token`](Self::verify_id_token).
    /// For an ID token from any other source, call
    /// [`verify_id_token`](Self::verify_id_token) instead.
    ///
    /// # Errors
    ///
    /// `server_error` when `id_token` is not a JWS with a JSON object
    /// payload.
    pub fn decode_id_token(&self, id_token: &str) -> Result<UserInfoClaims, OAuth2Error> {
        let malformed = || client_error(ErrorCode::Server, "malformed id_token");
        let payload = id_token.split('.').nth(1).ok_or_else(malformed)?;
        let bytes = base64url_decode(payload).map_err(|error| malformed().with_source(error))?;
        serde_json::from_slice(&bytes).map_err(|error| malformed().with_source(error))
    }

    /// Sends `request` with the current access token, through the client's
    /// [`HttpClient`] within `limits`.
    ///
    /// A DPoP-bound token goes as `Authorization: DPoP` with a proof for this
    /// request, and a `401` asking for a DPoP nonce is retried once with it.
    /// A `401` whose challenge says `error="invalid_token"` is retried once
    /// after a [`refresh`](Self::refresh); any other `401` is returned as it
    /// is, and so is the first `401` when the refresh fails. A request that
    /// already has an `Authorization` header, or a client with no stored
    /// token, is sent unchanged. The stored token is sent even when it has
    /// expired, so send only requests meant for the APIs it is for.
    ///
    /// # Errors
    ///
    /// `temporarily_unavailable` when the request cannot be sent, and
    /// `server_error` when the client refuses it or its response is too
    /// large.
    pub async fn fetch(
        &self,
        request: Request<Bytes>,
        limits: HttpLimits,
    ) -> Result<http::Response<Bytes>, OAuth2Error> {
        let stored = self.token_storage.get().await?;
        let retry = copy_request(&request)?;
        let first = self.send_with_token(request, stored, limits).await?;
        if first.status() != StatusCode::UNAUTHORIZED
            || !challenge_names_error(first.headers(), "invalid_token")
        {
            return Ok(first);
        }
        let Ok(access_token) = self.refresh().await else {
            return Ok(first);
        };
        let refreshed = self
            .token_storage
            .get()
            .await
            .ok()
            .flatten()
            .unwrap_or_else(|| TokenBundle::new(access_token));
        self.send_with_token(retry, Some(refreshed), limits).await
    }

    async fn send_with_token(
        &self,
        request: Request<Bytes>,
        tokens: Option<TokenBundle>,
        limits: HttpLimits,
    ) -> Result<http::Response<Bytes>, OAuth2Error> {
        const WHAT: &str = "resource server";
        let Some(tokens) = tokens.filter(|_| !request.headers().contains_key(AUTHORIZATION)) else {
            return send_within(&*self.http, request, limits, WHAT).await;
        };
        let url = Url::parse(&request.uri().to_string()).map_err(|error| {
            client_error(ErrorCode::Server, "the request URL is not absolute").with_source(error)
        })?;
        let method = request.method().clone();
        let retry = copy_request(&request)?;
        let mut request = request;
        request
            .headers_mut()
            .extend(self.authorization_headers(&tokens, &method, &url)?);
        let first = send_within(&*self.http, request, limits, WHAT).await?;
        self.record_dpop_nonce(&url, first.headers());
        if tokens.token_type != TokenType::DPoP || !asks_for_dpop_nonce(&first) {
            return Ok(first);
        }
        let mut retry = retry;
        retry
            .headers_mut()
            .extend(self.authorization_headers(&tokens, &method, &url)?);
        let response = send_within(&*self.http, retry, limits, WHAT).await?;
        self.record_dpop_nonce(&url, response.headers());
        Ok(response)
    }

    /// Revokes the stored refresh token (best effort), clears the stored
    /// session, emits [`ClientEvent::LoggedOut`], and returns the OpenID
    /// Connect end-session URL when the server has one, with
    /// `id_token_hint` and the options' `post_logout_redirect_uri`.
    ///
    /// A storage that cannot be read skips the revocation or the hint
    /// rather than failing the sign-out. The revocation is attempted even
    /// when clearing fails.
    ///
    /// # Errors
    ///
    /// The error clearing the storage returned, in which case nothing is
    /// emitted.
    pub async fn logout(&self, options: &LogoutOptions) -> Result<LogoutRedirect, OAuth2Error> {
        let version = self.session_version.fetch_add(1, Ordering::SeqCst) + 1;
        let refresh_token = self.read_refresh_token(false).await.ok().flatten();
        let id_token = self
            .token_storage
            .get()
            .await
            .ok()
            .flatten()
            .and_then(|tokens| tokens.id_token);
        if version != self.session_version.load(Ordering::SeqCst) {
            return Ok(LogoutRedirect::default());
        }
        let cleared = self.clear_session().await;
        if cleared.is_ok() {
            self.events.emit(&ClientEvent::LoggedOut {
                reason: LogoutReason::User,
            });
        }
        if let Some(refresh_token) = refresh_token {
            let _ = self
                .revoke(refresh_token.expose_secret(), Some("refresh_token"))
                .await;
        }
        cleared?;
        let Ok(Some(end_session)) = self.endpoint(Endpoint::EndSession).await else {
            return Ok(LogoutRedirect::default());
        };
        let Ok(mut url) = Url::parse(&end_session) else {
            return Ok(LogoutRedirect::default());
        };
        let mut params: Vec<(String, String)> = url
            .query_pairs()
            .map(|(name, value)| (name.into_owned(), value.into_owned()))
            .collect();
        if let Some(id_token) = &id_token {
            set_param(&mut params, "id_token_hint", id_token.expose_secret());
        }
        if let Some(return_to) = options
            .return_to
            .as_deref()
            .filter(|value| !value.is_empty())
        {
            set_param(&mut params, "post_logout_redirect_uri", return_to);
        }
        url.set_query(None);
        if !params.is_empty() {
            url.query_pairs_mut().extend_pairs(&params);
        }
        Ok(LogoutRedirect {
            url: Some(url.into()),
        })
    }

    /// The signed-in user's claims: the decoded ID token when one was
    /// issued, otherwise the userinfo endpoint when one is known, otherwise
    /// `None`. `None` too when no token is stored.
    ///
    /// # Errors
    ///
    /// The errors of [`decode_id_token`](Self::decode_id_token) or
    /// [`get_user_info`](Self::get_user_info), or of the token storage.
    pub async fn get_user(&self) -> Result<Option<UserInfoClaims>, OAuth2Error> {
        self.resolve_user(true).await
    }

    async fn resolve_user(
        &self,
        report_transient: bool,
    ) -> Result<Option<UserInfoClaims>, OAuth2Error> {
        let Some(tokens) = self.token_storage.get().await? else {
            return Ok(None);
        };
        if let Some(id_token) = &tokens.id_token {
            return self.decode_id_token(id_token.expose_secret()).map(Some);
        }
        if self.lock().endpoints.user_info.is_some() {
            return self.fetch_user_info(report_transient).await.map(Some);
        }
        Ok(None)
    }

    /// The session as this client sees it, from the stored tokens; there is
    /// no network call unless the claims come from the userinfo endpoint.
    ///
    /// It is authenticated while a non-empty access token is stored and not
    /// past its expiry. An expired one that a stored refresh token could
    /// revive, or a refresh token with no access token at all, also reads as
    /// authenticated, with `session_expires_in` of 0 and, for the latter, no
    /// user: call [`renew_session`](Self::renew_session) to revive it.
    ///
    /// It never fails: an error reports the signed-out state and emits
    /// [`ClientEvent::Error`].
    pub async fn get_session(&self) -> SessionState {
        self.session(false).await
    }

    /// Refreshes the access token, then reports the session. It never
    /// fails and never emits [`ClientEvent::Error`], since it runs on a
    /// timer: a dead grant has already cleared the session and emitted
    /// [`ClientEvent::LoggedOut`], and any other failure leaves the stored
    /// tokens as they were. A client without a refresh token cannot renew.
    pub async fn renew_session(&self) -> SessionState {
        let _ = self.shared_refresh(false).await;
        self.session(true).await
    }

    async fn session(&self, quiet: bool) -> SessionState {
        match self.read_session(quiet).await {
            Ok(state) => state,
            Err(error) => {
                if !quiet {
                    self.emit_error(&error);
                }
                SessionState::signed_out()
            }
        }
    }

    async fn read_session(&self, quiet: bool) -> Result<SessionState, OAuth2Error> {
        let tokens = self
            .token_storage
            .get()
            .await?
            .filter(|tokens| !tokens.access_token.is_empty());
        let Some(tokens) = tokens else {
            if self.stored_refresh_token().await?.is_none() {
                return Ok(SessionState::signed_out());
            }
            return Ok(SessionState {
                is_authenticated: true,
                user: None,
                session_expires_in: Some(0),
                logout_url: None,
            });
        };
        let expires_in = tokens
            .access_token_expires_at
            .map(|expires_at| rounded_seconds_until(self.clock.now(), expires_at));
        if expires_in.is_some_and(|seconds| seconds <= 0)
            && self.stored_refresh_token().await?.is_none()
        {
            return Ok(SessionState::signed_out());
        }
        Ok(SessionState {
            is_authenticated: true,
            user: self.resolve_user(!quiet).await?,
            session_expires_in: expires_in.map(|seconds| u64::try_from(seconds).unwrap_or(0)),
            logout_url: None,
        })
    }

    async fn stored_refresh_token(&self) -> Result<Option<SecretString>, OAuth2Error> {
        match &self.refresh_token_storage {
            Some(storage) => Ok(storage.get().await?),
            None => Ok(None),
        }
    }

    /// The current access token, refreshed first when it expires within 30
    /// seconds or no bundle is stored.
    ///
    /// # Errors
    ///
    /// The errors of [`refresh`](Self::refresh), when a refresh is needed.
    pub async fn get_access_token(&self) -> Result<SecretString, OAuth2Error> {
        Ok(self.current_tokens(true).await?.access_token)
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
        let tokens = self.current_tokens(true).await?;
        self.authorization_headers(&tokens, method, url)
    }

    fn authorization_headers(
        &self,
        tokens: &TokenBundle,
        method: &Method,
        url: &Url,
    ) -> Result<HeaderMap, OAuth2Error> {
        let mut headers = HeaderMap::new();
        let token = tokens.access_token.expose_secret();
        if tokens.token_type == TokenType::DPoP {
            headers.insert(
                AUTHORIZATION,
                secret_header_value(&format!("DPoP {token}"))?,
            );
            let proof = self.dpop_proof(method.as_str(), url, Some(token))?;
            headers.insert(DPOP, header_value(&proof)?);
        } else {
            headers.insert(
                AUTHORIZATION,
                secret_header_value(&format!("Bearer {token}"))?,
            );
        }
        Ok(headers)
    }

    async fn current_tokens(&self, report_transient: bool) -> Result<TokenBundle, OAuth2Error> {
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
        let access_token = self.shared_refresh(report_transient).await?;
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
            return Err(client_error(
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

    fn client_form(
        &self,
        body: &mut Vec<(&'static str, String)>,
    ) -> Result<(HeaderMap, Bytes), OAuth2Error> {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, FORM);
        headers.insert(ACCEPT, JSON);
        match &self.client_secret {
            Some(secret)
                if self.token_endpoint_auth_method == TokenEndpointAuthMethod::ClientSecretPost =>
            {
                body.retain(|(name, _)| *name != "client_id" && *name != "client_secret");
                body.push(("client_id", self.client_id.clone()));
                body.push(("client_secret", secret.expose_secret().to_owned()));
            }
            Some(secret) => {
                body.retain(|(name, _)| *name != "client_id");
                headers.insert(
                    AUTHORIZATION,
                    secret_header_value(&encode_basic_auth(
                        &self.client_id,
                        secret.expose_secret(),
                    ))?,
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
                .extend_pairs(body.iter())
                .finish(),
        );
        Ok((headers, body))
    }

    async fn post_form(
        &self,
        endpoint: Endpoint,
        mut body: Vec<(&'static str, String)>,
        what: &str,
    ) -> Result<http::Response<Bytes>, OAuth2Error> {
        let url = self.require_endpoint(endpoint).await?;
        let (headers, body) = self.client_form(&mut body)?;
        let mut request = Request::post(url.as_str())
            .body(body)
            .map_err(|error| request_error(what, error))?;
        *request.headers_mut() = headers;
        send_guarded(&*self.http, request, what).await
    }

    async fn post_token(
        &self,
        mut body: Vec<(&'static str, String)>,
        origin: Option<&str>,
        original: Option<&str>,
    ) -> Result<Map<String, Value>, OAuth2Error> {
        const WHAT: &str = "token endpoint";
        let endpoint = self.require_endpoint(Endpoint::Token).await?;
        let url = Url::parse(&endpoint).map_err(|error| {
            client_error(ErrorCode::Server, "the token endpoint is not a URL").with_source(error)
        })?;
        let (headers, body) = self.client_form(&mut body)?;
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
                    if let Some(id_token) = response
                        .get("id_token")
                        .filter(|id_token| id_token.as_str() != Some(""))
                    {
                        self.verify_id_token_with(id_token, origin, original)
                            .await?;
                    }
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
            client_error(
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
        self.clear_stores().await?;
        Ok(ClearOutcome::Cleared)
    }

    async fn clear_session(&self) -> Result<(), OAuth2Error> {
        self.session_version.fetch_add(1, Ordering::SeqCst);
        let _writing = self.session_writes.lock().await;
        self.clear_stores().await
    }

    async fn clear_stores(&self) -> Result<(), OAuth2Error> {
        self.token_storage.clear().await?;
        if let Some(storage) = &self.refresh_token_storage {
            storage.clear().await?;
        }
        if let Some(storage) = &self.auth_request_storage {
            storage.clear().await?;
        }
        Ok(())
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

fn token_form(token: &str, token_type_hint: Option<&str>) -> Vec<(&'static str, String)> {
    let mut body = vec![("token", token.to_owned())];
    if let Some(hint) = token_type_hint.filter(|value| !value.is_empty()) {
        body.push(("token_type_hint", hint.to_owned()));
    }
    body
}

fn challenge_names_error(headers: &HeaderMap, code: &str) -> bool {
    let wanted = format!("error=\"{code}\"");
    headers.get_all(WWW_AUTHENTICATE).iter().any(|value| {
        let compact: String = String::from_utf8_lossy(value.as_bytes())
            .chars()
            .filter(|character| !character.is_whitespace())
            .collect();
        compact.to_ascii_lowercase().contains(&wanted)
    })
}

fn asks_for_dpop_nonce(response: &http::Response<Bytes>) -> bool {
    response.status() == StatusCode::UNAUTHORIZED
        && response.headers().contains_key(DPOP_NONCE)
        && challenge_names_error(response.headers(), "use_dpop_nonce")
}

fn copy_request(request: &Request<Bytes>) -> Result<Request<Bytes>, OAuth2Error> {
    let mut copy = Request::builder()
        .method(request.method().clone())
        .uri(request.uri().clone())
        .version(request.version())
        .body(request.body().clone())
        .map_err(|error| request_error("resource server", error))?;
    *copy.headers_mut() = request.headers().clone();
    Ok(copy)
}

fn rounded_seconds_until(now: SystemTime, expires_at: SystemTime) -> i64 {
    let millis = match expires_at.duration_since(now) {
        Ok(ahead) => i128::try_from(ahead.as_millis()).unwrap_or(i128::MAX),
        Err(behind) => -i128::try_from(behind.duration().as_millis()).unwrap_or(i128::MAX),
    };
    i64::try_from(millis.saturating_add(500).div_euclid(1000)).unwrap_or(i64::MAX)
}

/// The one description every ID token refusal carries; the reason is its
/// source.
const LOGOUT_TOKEN_REFUSED: &str =
    "the logout_token did not verify (OpenID Connect Back-Channel Logout 1.0 §2.6)";
const ID_TOKEN_REFUSED: &str = "the authorization server returned an id_token that did not verify (OpenID Connect Core 1.0 \
     §3.1.3.7)";

fn id_token_refused(rejected: IdTokenRejected) -> OAuth2Error {
    client_error(ErrorCode::Server, ID_TOKEN_REFUSED).with_source(rejected)
}

fn logout_token_refused(rejected: IdTokenRejected) -> OAuth2Error {
    client_error(ErrorCode::Server, LOGOUT_TOKEN_REFUSED).with_source(rejected)
}

const LOGOUT_TOKEN_TYPES: &[&str] = &[
    "JWT",
    "application/jwt",
    "logout+jwt",
    "application/logout+jwt",
];
const BACKCHANNEL_LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

fn jws_header_alg(token: &str) -> Option<String> {
    let header = token.split('.').next()?;
    let bytes = base64url_decode(header).ok()?;
    match serde_json::from_slice::<Value>(&bytes).ok()? {
        Value::Object(mut header) => match header.remove("alg") {
            Some(Value::String(alg)) => Some(alg),
            _ => None,
        },
        _ => None,
    }
}

fn decode_payload(token: &str) -> Option<Map<String, Value>> {
    let payload = token.split('.').nth(1)?;
    let bytes = base64url_decode(payload).ok()?;
    match serde_json::from_slice::<Value>(&bytes).ok()? {
        Value::Object(claims) => Some(claims),
        _ => None,
    }
}

fn assert_id_token_settings(options: &DirectClientOptions) -> Result<(), OAuth2Error> {
    let jwks = options
        .endpoints
        .as_ref()
        .and_then(|endpoints| endpoints.jwks.as_ref());
    if options.issuer.is_some() && options.expected_issuer.is_some() {
        return Err(misconfigured(
            "pass expected_issuer only with endpoints; with an issuer the discovery document \
             names it"
                .to_owned(),
        ));
    }
    if jwks.is_some()
        && options
            .id_token_keys
            .as_ref()
            .is_some_and(|keys| keys.is_fixed())
    {
        return Err(misconfigured(
            "pass either endpoints.jwks or fixed id_token_keys, not both".to_owned(),
        ));
    }
    if options.expected_issuer.as_deref() == Some("") {
        // An empty expected issuer would accept a signed token whose `iss` is "".
        return Err(misconfigured(
            "expected_issuer must be a non-empty issuer identifier".to_owned(),
        ));
    }
    if options.issuer.is_none()
        && options.expected_issuer.is_none()
        && (options.id_token_keys.is_some() || jwks.is_some())
    {
        return Err(misconfigured(
            "an ID token key source without an issuer needs expected_issuer, the issuer an ID \
             token's iss must equal"
                .to_owned(),
        ));
    }
    if let Some(endpoints) = &options.endpoints
        && (endpoints.authorization.is_some() || endpoints.device_authorization.is_some())
        && jwks.is_none()
        && options.id_token_keys.is_none()
    {
        return Err(misconfigured(
            "a client with an authorization or device_authorization endpoint receives ID tokens, \
             which must be verified: set endpoints.jwks (the issuer's jwks_uri) or id_token_keys"
                .to_owned(),
        ));
    }
    if let Some(keys) = &options.id_token_keys
        && !keys.is_fixed()
        && jwks.is_none()
        && options.issuer.is_none()
    {
        return Err(misconfigured(
            "id_token_keys that fetch need a jwks_uri: set endpoints.jwks or an issuer".to_owned(),
        ));
    }
    Ok(())
}

fn misconfigured(description: String) -> OAuth2Error {
    client_error(ErrorCode::Server, description)
}

fn request_error(what: &str, error: http::Error) -> OAuth2Error {
    client_error(
        ErrorCode::Server,
        format!("could not build the request to the {what}"),
    )
    .with_source(error)
}

fn header_value(value: &str) -> Result<HeaderValue, OAuth2Error> {
    HeaderValue::from_str(value).map_err(|error| {
        client_error(ErrorCode::Server, "a header value is not valid").with_source(error)
    })
}

/// A header value carrying a credential, marked sensitive so a transport
/// that logs or prints requests leaves it out.
pub(super) fn secret_header_value(value: &str) -> Result<HeaderValue, OAuth2Error> {
    let mut value = header_value(value)?;
    value.set_sensitive(true);
    Ok(value)
}

fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => domain == "localhost" || domain.ends_with(".localhost"),
        Some(Host::Ipv4(address)) => address.is_loopback(),
        Some(Host::Ipv6(address)) => address.is_loopback(),
        None => false,
    }
}

pub(super) fn unsafe_endpoint_reason(value: &str, allow_insecure: bool) -> Option<&'static str> {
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
            return Err(client_error(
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
        return Err(client_error(
            ErrorCode::Server,
            "the discovery document reported no `issuer` (RFC 8414 section 3.3)",
        ));
    };
    if trim_slash(reported) != trim_slash(issuer) {
        return Err(client_error(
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

pub(crate) fn authorize_param_name_refusal(name: &str) -> Option<&'static str> {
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
            client_error(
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

fn expires_in_seconds(value: &Value) -> Option<f64> {
    match value {
        Value::String(text) => {
            let (whole, fraction) = text.split_once('.').unwrap_or((text, "0"));
            let digits =
                |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
            if digits(whole) && digits(fraction) {
                text.parse().ok()
            } else {
                None
            }
        }
        _ => value.as_f64(),
    }
}

fn response_to_bundle(response: &Map<String, Value>, now: SystemTime) -> TokenBundle {
    let mut bundle = TokenBundle::new(string_field(response, "access_token").unwrap_or_default());
    bundle.token_type = match response.get("token_type").and_then(Value::as_str) {
        Some(token_type) if token_type.eq_ignore_ascii_case("dpop") => TokenType::DPoP,
        _ => TokenType::Bearer,
    };
    bundle.access_token_expires_at = response
        .get("expires_in")
        .and_then(expires_in_seconds)
        .filter(|seconds| seconds.is_finite() && *seconds > 0.0)
        .and_then(|seconds| Duration::try_from_secs_f64(seconds).ok())
        .and_then(|lifetime| now.checked_add(lifetime));
    bundle.scope = string_field(response, "scope");
    bundle.id_token = string_field(response, "id_token").map(SecretString::from);
    bundle
}

#[cfg(test)]
mod tests;
