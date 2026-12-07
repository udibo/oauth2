//! The development identity provider itself: a real [`AuthorizationServer`]
//! over the in-memory stores, served on a socket with a sign-in page, an
//! optional consent screen, RP-initiated logout, CORS for the configured
//! clients' origins, and a test-control surface under `/__admin/`.
//!
//! The protocol behaviour is the same code an application runs in
//! production. What makes it a development tool is the storage (memory,
//! dropped on exit) and the admin endpoints, which mint tokens for any seeded
//! user without their password.
//!
//! Guardrails enforced rather than documented: the admin endpoints require a
//! startup token in a custom header (so a browser must preflight, and a
//! drive-by page cannot); a non-loopback bind needs an explicit opt-in, and
//! turns the one-click sign-in off; on loopback, a request whose `Host` is
//! not this server is refused (DNS rebinding); the issuer is pinned at
//! startup instead of read from `Host`; the sign-in and consent forms carry
//! single-use tokens; and the pages forbid framing and scripts.

use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use bytes::Bytes;
use http::header::{
    CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, COOKIE, LOCATION, ORIGIN, SET_COOKIE, VARY,
};
use http::{HeaderMap, HeaderValue, Method, StatusCode, Uri};
use http_body_util::{BodyExt as _, Limited};
use serde_json::{Map, Value, json};
use udibo_oauth2::authorization::grants::{
    AuthorizationCodeGrant, ClientCredentialsGrant, PasswordGrant, RefreshTokenGrant,
};
use udibo_oauth2::authorization::signing_keys::{
    CheckClientTokenSizesOptions, JwtTokenGenerator, SigningKey, SigningKeyProvider,
    StaticSigningKeyProvider, UserClaims, VerifyJwtOptions, check_client_token_sizes, verify_jwt,
};
use udibo_oauth2::authorization::{
    AuthenticateUser, Authenticated, Authentication, AuthenticationOutcome, AuthorizationServer,
    AuthorizeAuthentication, Consent, EndSession, EndSessionRequest, EndSessionResult,
    HandleConsent, satisfies_authentication_request,
};
use udibo_oauth2::crypto::{base64url_decode, random_token, timing_safe_equal_string};
use udibo_oauth2::error::ServiceError;
use udibo_oauth2::models::{
    AccessTokenFormat, AuthenticationContext, Client, GrantType, SigningAlgorithm, User,
};
use udibo_oauth2::pkce::{generate_code_challenge, generate_code_verifier, generate_state};
use udibo_oauth2::scope::Scope;
use udibo_oauth2::secret::SecretString;
use udibo_oauth2::services::{
    AccessTokenRequest, ClientService as _, DefaultTokenPolicy, OpaqueTokenGenerator,
    RefreshTokenRequest, StaticResolver, TokenGenerator, UserService as _,
};
use udibo_oauth2::url::{SafeReturnToOptions, safe_return_to};
use udibo_oauth2::{OAuth2Types, Request, Response};
use udibo_oauth2_testing::{MemoryClientService, MemoryContext, MemoryUserService};
use url::form_urlencoded;

use super::claims::{claims_for_scope, claims_supported_by};
use super::config::{self, ConsentMode, DevIdpClient, DevIdpConfig};
use super::pages::{
    LoginPage, add_page_security_headers, consent_page, html_response, login_page, message_page,
    status_page,
};

const SESSION_COOKIE: &str = "dev_idp_session";
const CONSENT_COOKIE: &str = "dev_idp_consent";
const CONSENT_LIFETIME_SECONDS: u64 = 120;
const FORM_TOKEN_LIFETIME_SECONDS: u64 = 600;
const MAX_FORM_TOKENS: usize = 1000;

/// The shortest admin token a caller may choose.
pub(crate) const MIN_ADMIN_TOKEN_LENGTH: usize = 16;
const REAUTHENTICATION_WINDOW_SECONDS: u64 = 600;
const CORS_PREFLIGHT_MAX_AGE: &str = "600";

/// The header the admin endpoints require, carrying the token printed at
/// startup.
pub(crate) const ADMIN_TOKEN_HEADER: &str = "x-admin-token";

const CORS_PATHS: &[&str] = &[
    "/.well-known/openid-configuration",
    "/.well-known/oauth-authorization-server",
    "/token",
    "/revoke",
    "/userinfo",
    "/jwks",
];

/// Whether a bind address only accepts connections from this machine. A
/// non-loopback bind exposes the admin endpoints to the network, so it needs
/// an explicit opt-in.
pub(crate) fn is_loopback_hostname(hostname: &str) -> bool {
    matches!(hostname, "localhost" | "127.0.0.1" | "::1" | "[::1]")
        || hostname
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|address| address.octets()[0] == 127)
}

fn is_wildcard(address: IpAddr) -> bool {
    address.is_unspecified()
}

/// A seeded user.
#[derive(Clone, Debug)]
pub(crate) struct IdpUser {
    id: String,
    username: String,
    claims: Map<String, Value>,
}

impl IdpUser {
    /// The user's claims with `preferred_username` first, as tokens see
    /// them; a seeded `preferred_username` claim wins.
    fn claims(&self) -> Map<String, Value> {
        let mut claims = Map::new();
        claims.insert(
            "preferred_username".to_owned(),
            Value::from(self.username.clone()),
        );
        claims.extend(self.claims.clone());
        claims
    }
}

impl User for IdpUser {
    fn id(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.id)
    }

    fn username(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed(&self.username))
    }
}

/// A registered client.
#[derive(Clone, Debug)]
pub(crate) struct IdpClient {
    id: String,
    grants: Vec<GrantType>,
    redirect_uris: Vec<String>,
    post_logout_redirect_uris: Vec<String>,
    access_token_format: AccessTokenFormat,
    id_token_signed_response_alg: Option<SigningAlgorithm>,
    access_token_signed_response_alg: Option<SigningAlgorithm>,
}

impl IdpClient {
    fn from_config(client: &DevIdpClient) -> Result<Self, String> {
        Ok(Self {
            id: client.id.clone(),
            grants: client
                .grants
                .iter()
                .map(|grant| {
                    grant
                        .parse()
                        .map_err(|_| format!("client {} has an invalid grant {grant}", client.id))
                })
                .collect::<Result<_, _>>()?,
            redirect_uris: client.redirect_uris.clone(),
            post_logout_redirect_uris: client.post_logout_redirect_uris(),
            access_token_format: match client.jwt_audience() {
                Some(_) => AccessTokenFormat::Jwt,
                None => AccessTokenFormat::Opaque,
            },
            id_token_signed_response_alg: client.id_token_signed_response_alg,
            access_token_signed_response_alg: client.access_token_signed_response_alg,
        })
    }
}

impl Client for IdpClient {
    fn id(&self) -> &str {
        &self.id
    }

    fn grants(&self) -> &[GrantType] {
        &self.grants
    }

    fn redirect_uris(&self) -> &[String] {
        &self.redirect_uris
    }

    fn post_logout_redirect_uris(&self) -> &[String] {
        &self.post_logout_redirect_uris
    }

    fn id_token_signed_response_alg(&self) -> Option<SigningAlgorithm> {
        self.id_token_signed_response_alg
    }

    fn access_token_signed_response_alg(&self) -> Option<SigningAlgorithm> {
        self.access_token_signed_response_alg
    }

    fn access_token_format(&self) -> AccessTokenFormat {
        self.access_token_format
    }
}

/// The provider's types.
#[derive(Clone, Debug)]
pub(crate) struct Idp;

impl OAuth2Types for Idp {
    type Client = IdpClient;
    type User = IdpUser;
}

type Context = Arc<MemoryContext<Idp>>;
type Server = AuthorizationServer<Idp, StaticResolver<MemoryContext<Idp>>>;

#[derive(Clone, Debug)]
struct Session {
    user_id: String,
    auth_time: u64,
    signed_in_for: Option<String>,
}

impl Session {
    fn new(user_id: String, signed_in_for: Option<String>) -> Self {
        Self {
            user_id,
            auth_time: now_seconds(),
            signed_in_for,
        }
    }
}

#[derive(Clone, Debug)]
struct ConsentDecision {
    user_id: String,
    client_id: String,
    return_to: String,
    created_at: u64,
    approved: bool,
}

/// What a single-use form token was issued for.
#[derive(Clone, Debug, PartialEq, Eq)]
enum FormPurpose {
    Login,
    /// The consent form for `return_to`, shown to the browser holding
    /// `session_id`.
    Consent {
        session_id: String,
        return_to: String,
    },
}

#[derive(Clone, Debug)]
struct FormToken {
    purpose: FormPurpose,
    created_at: u64,
}

/// Single-use tokens for the sign-in and consent forms, oldest first.
#[derive(Default)]
struct FormTokens {
    order: std::collections::VecDeque<String>,
    tokens: HashMap<String, FormToken>,
}

impl FormTokens {
    fn issue(&mut self, purpose: FormPurpose) -> String {
        let now = now_seconds();
        while let Some(oldest) = self.order.front() {
            let expired = self.tokens.get(oldest).is_none_or(|token| {
                now.saturating_sub(token.created_at) > FORM_TOKEN_LIFETIME_SECONDS
            });
            if !expired && self.tokens.len() < MAX_FORM_TOKENS {
                break;
            }
            if let Some(oldest) = self.order.pop_front() {
                self.tokens.remove(&oldest);
            }
        }
        let id = random_token(16);
        self.order.push_back(id.clone());
        self.tokens.insert(
            id.clone(),
            FormToken {
                purpose,
                created_at: now,
            },
        );
        id
    }

    /// The token's purpose, once, while it is fresh.
    fn take(&mut self, id: Option<&str>) -> Option<FormPurpose> {
        let token = self.tokens.remove(id?)?;
        (now_seconds().saturating_sub(token.created_at) <= FORM_TOKEN_LIFETIME_SECONDS)
            .then_some(token.purpose)
    }
}

type Sessions = Arc<Mutex<HashMap<String, Session>>>;

/// Everything `/__admin/reset` drops.
struct State {
    server: Server,
    users: Arc<MemoryUserService<Idp>>,
    clients: Arc<MemoryClientService<Idp>>,
    sessions: Sessions,
    consents: Mutex<HashMap<String, ConsentDecision>>,
    form_tokens: Mutex<FormTokens>,
    secrets: HashMap<String, String>,
}

/// The provider: its configuration, keys and current state.
pub(crate) struct Provider {
    config: DevIdpConfig,
    issuer: String,
    admin_token: String,
    /// Whether `as=` signs a user in without a password: loopback only.
    quick_sign_in: bool,
    /// The `Host` values answered; `None` answers any (a non-loopback bind).
    served_hosts: Option<BTreeSet<String>>,
    signing_keys: Arc<StaticSigningKeyProvider>,
    cors_origins: BTreeSet<String>,
    state: RwLock<Arc<State>>,
}

/// What an error says, without its code.
fn message_of(error: &udibo_oauth2::error::OAuth2Error) -> String {
    error
        .description()
        .map_or_else(|| error.to_string(), str::to_owned)
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// Issues JWT access tokens to the clients that have an audience and opaque
/// tokens to the rest.
struct IdpTokens {
    jwt: HashMap<String, JwtTokenGenerator<Idp>>,
}

#[async_trait]
impl TokenGenerator<Idp> for IdpTokens {
    async fn generate_access_token(
        &self,
        request: &AccessTokenRequest<'_, Idp>,
    ) -> Result<SecretString, ServiceError> {
        match self.jwt.get(request.client.id()) {
            Some(generator) => generator.generate_access_token(request).await,
            None => OpaqueTokenGenerator.generate_access_token(request).await,
        }
    }

    async fn generate_refresh_token(
        &self,
        request: &RefreshTokenRequest<'_, Idp>,
    ) -> Result<SecretString, ServiceError> {
        OpaqueTokenGenerator.generate_refresh_token(request).await
    }
}

/// The seeded claims `scope` releases, for ID tokens and UserInfo.
struct IdpClaims;

#[async_trait]
impl UserClaims<Idp> for IdpClaims {
    async fn user_claims(
        &self,
        user: &IdpUser,
        scope: Option<&Scope>,
        _client: &IdpClient,
        _authentication_context: Option<&AuthenticationContext>,
    ) -> Result<Map<String, Value>, ServiceError> {
        Ok(claims_for_scope(&user.claims(), scope))
    }
}

/// Drops the browser's session at `/end_session`.
struct SignOut(Sessions);

#[async_trait]
impl EndSession<Idp> for SignOut {
    async fn end_session(
        &self,
        request: &EndSessionRequest<'_, Idp>,
    ) -> Result<EndSessionResult, ServiceError> {
        if let Some(id) = read_cookie(request.request.headers(), SESSION_COOKIE) {
            lock(&self.0).remove(&id);
        }
        let mut result = EndSessionResult::new();
        result
            .headers
            .insert(SET_COOKIE, cookie(SESSION_COOKIE, "", Some(0)));
        Ok(result)
    }
}

/// Refuses a client whose token algorithms the provider has no key for, or
/// whose tokens for a seeded user would be too large to carry.
async fn check_clients_can_be_signed(
    config: &DevIdpConfig,
    signing_keys: &StaticSigningKeyProvider,
    issuer: &str,
) -> Result<(), String> {
    let algorithms = signing_keys.signing_algorithms();
    for client in &config.clients {
        for (alg, kind) in [
            (client.id_token_signed_response_alg, "ID tokens"),
            (client.access_token_signed_response_alg, "access tokens"),
        ] {
            if let Some(alg) = alg
                && !algorithms.contains(&alg)
            {
                return Err(format!(
                    "client {} asks for {alg} {kind}, but the provider has no {alg} signing key; \
                     add one to \"signingKey\" or \"signingAlgorithms\"",
                    client.id
                ));
            }
        }
        let registered = IdpClient::from_config(client)?;
        let id_token = client
            .grants
            .iter()
            .any(|grant| grant != "client_credentials");
        for user in &config.users {
            let seeded = IdpUser {
                id: user.id.clone(),
                username: user.username.clone(),
                claims: user.claims.clone(),
            };
            let mut options = CheckClientTokenSizesOptions::new(signing_keys, issuer)
                .with_subject(&user.id)
                .with_id_token_claims(seeded.claims());
            if !id_token {
                options = options.without_id_token();
            }
            if let Some(audience) = client.jwt_audience() {
                options = options.with_audience(audience);
            }
            check_client_token_sizes(&registered, &options)
                .await
                .map_err(|error| format!("{} for user {}", message_of(&error), user.id))?;
        }
    }
    Ok(())
}

fn build_state(
    config: &DevIdpConfig,
    signing_keys: &Arc<StaticSigningKeyProvider>,
    issuer: &str,
) -> Result<State, String> {
    let fail = |error: udibo_oauth2::error::OAuth2Error| message_of(&error);
    let mut memory = MemoryContext::<Idp>::new(Some(issuer));
    memory.policy = Arc::new(
        DefaultTokenPolicy::new()
            .with_access_token_lifetime(Duration::from_secs(config.access_token_lifetime)),
    );
    let keys: Arc<dyn SigningKeyProvider> = signing_keys.clone();
    let jwt = config
        .clients
        .iter()
        .filter_map(|client| {
            client.jwt_audience().map(|audience| {
                (
                    client.id.clone(),
                    JwtTokenGenerator::new(keys.clone(), issuer)
                        .with_audience(audience)
                        .with_lifetime(Duration::from_secs(config.access_token_lifetime)),
                )
            })
        })
        .collect();
    memory.generator = Arc::new(IdpTokens { jwt });

    let mut secrets = HashMap::new();
    for user in &config.users {
        memory
            .users
            .add(
                IdpUser {
                    id: user.id.clone(),
                    username: user.username.clone(),
                    claims: user.claims.clone(),
                },
                &user.password,
            )
            .map_err(fail)?;
    }
    for client in &config.clients {
        memory
            .clients
            .add(
                IdpClient::from_config(client)?,
                client.secret.as_deref(),
                client.owner_user_id.as_deref(),
            )
            .map_err(fail)?;
        if let Some(secret) = &client.secret {
            secrets.insert(client.id.clone(), secret.clone());
        }
    }
    let users = memory.users.clone();
    let clients = memory.clients.clone();

    let sessions: Sessions = Arc::new(Mutex::new(HashMap::new()));
    let seeded_claims: Vec<Map<String, Value>> = config
        .users
        .iter()
        .map(|user| {
            IdpUser {
                id: user.id.clone(),
                username: user.username.clone(),
                claims: user.claims.clone(),
            }
            .claims()
        })
        .collect();
    let mut builder = AuthorizationServer::builder(StaticResolver::new(memory))
        .scopes_supported(config.scopes_supported.clone())
        .claims_supported(claims_supported_by(&seeded_claims))
        .signing_keys(keys)
        .user_claims(IdpClaims)
        .end_session(SignOut(sessions.clone()));
    if config.grants.authorization_code {
        builder = builder.authorization_code(
            AuthorizationCodeGrant::new()
                .with_refresh_token(config.grants.refresh_token)
                .with_require_pkce(config.require_pkce),
        );
    }
    if config.grants.client_credentials {
        builder = builder.client_credentials(ClientCredentialsGrant::new());
    }
    if config.grants.refresh_token {
        builder = builder.refresh_token(RefreshTokenGrant::new());
    }
    if config.grants.password {
        builder =
            builder.password(PasswordGrant::new().with_refresh_token(config.grants.refresh_token));
    }
    Ok(State {
        server: builder.build().map_err(fail)?,
        users,
        clients,
        sessions,
        consents: Mutex::new(HashMap::new()),
        form_tokens: Mutex::new(FormTokens::default()),
        secrets,
    })
}

fn read_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|header| header.split(';'))
        .find_map(|entry| {
            let (key, value) = entry.split_once('=')?;
            (key.trim() == name).then(|| {
                form_urlencoded::parse(format!("v={}", value.trim().replace('+', "%2B")).as_bytes())
                    .next()
                    .map(|(_, value)| value.into_owned())
                    .unwrap_or_default()
            })
        })
}

fn cookie(name: &str, value: &str, max_age: Option<u64>) -> HeaderValue {
    let encoded: String = form_urlencoded::byte_serialize(value.as_bytes())
        .collect::<String>()
        .replace('+', "%20");
    let mut parts = vec![
        format!("{name}={encoded}"),
        "Path=/".to_owned(),
        "HttpOnly".to_owned(),
        "SameSite=Lax".to_owned(),
    ];
    if let Some(max_age) = max_age {
        parts.push(format!("Max-Age={max_age}"));
    }
    HeaderValue::from_str(&parts.join("; ")).unwrap_or_else(|_| HeaderValue::from_static(""))
}

fn with_header(mut response: Response, name: http::HeaderName, value: HeaderValue) -> Response {
    response.headers_mut().insert(name, value);
    response
}

fn redirect(location: &str, set_cookie: Option<HeaderValue>) -> Response {
    let mut response = Response::new(Bytes::new());
    *response.status_mut() = StatusCode::SEE_OTHER;
    if let Ok(location) = HeaderValue::from_str(location) {
        response.headers_mut().insert(LOCATION, location);
    }
    if let Some(set_cookie) = set_cookie {
        response.headers_mut().insert(SET_COOKIE, set_cookie);
    }
    response
}

fn json_response(body: &Value, status: StatusCode) -> Response {
    let mut response = Response::new(Bytes::from(body.to_string()));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn json_error(status: StatusCode, message: &str) -> Response {
    json_response(&json!({ "error": message }), status)
}

/// Adds `nosniff` to every response, and the page headers to HTML the
/// library rendered.
fn add_security_headers(response: &mut Response) {
    let headers = response.headers_mut();
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    let html = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("text/html"));
    if html && !headers.contains_key("content-security-policy") {
        add_page_security_headers(headers);
    }
}

fn host_authority(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// The `Host` values the server answers: its issuer, the address it bound
/// and the name it was asked to bind, plus the loopback names when bound to
/// loopback. Anything else is a page that resolved its own name to this
/// machine (DNS rebinding).
fn served_hosts(
    issuer: &str,
    address: SocketAddr,
    hostname: &str,
    loopback: bool,
) -> BTreeSet<String> {
    let port = address.port();
    let mut names = vec![address.ip().to_string(), bind_host(hostname).to_owned()];
    if loopback {
        names.extend(["localhost", "127.0.0.1", "::1"].map(str::to_owned));
    }
    let mut hosts: BTreeSet<String> = names
        .iter()
        .map(|host| host_authority(host, port))
        .collect();
    if let Ok(issuer) = url::Url::parse(issuer)
        && let Some(host) = issuer.host_str()
    {
        let host = bind_host(host);
        match issuer.port_or_known_default() {
            Some(port) if issuer.port().is_none() => {
                hosts.insert(host.to_owned());
                hosts.insert(host_authority(host, port));
            }
            Some(port) => {
                hosts.insert(host_authority(host, port));
            }
            None => {
                hosts.insert(host.to_owned());
            }
        }
    }
    hosts
        .into_iter()
        .map(|host| host.to_ascii_lowercase())
        .collect()
}

/// A failure the provider's own endpoints answer as `{ "error": message }`.
struct Failure {
    status: StatusCode,
    message: String,
}

impl Failure {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }
}

impl From<ServiceError> for Failure {
    fn from(error: ServiceError) -> Self {
        Self::bad_request(error.to_string())
    }
}

fn reject_unauthorized_admin(request: &Request, admin_token: &str) -> Option<Response> {
    let headers = request.headers();
    if headers.contains_key(ORIGIN) {
        return Some(json_error(
            StatusCode::FORBIDDEN,
            "the admin API refuses browser cross-origin requests; call it from your test runner",
        ));
    }
    let presented = headers
        .get(ADMIN_TOKEN_HEADER)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if presented.is_empty() || !timing_safe_equal_string(presented, admin_token) {
        return Some(json_error(
            StatusCode::UNAUTHORIZED,
            &format!(
                "the admin API requires the {ADMIN_TOKEN_HEADER} header; its value is printed at startup"
            ),
        ));
    }
    if request.method() == Method::POST {
        let content_type = headers
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if !content_type.starts_with("application/json") {
            return Some(json_error(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "the admin API requires content-type: application/json",
            ));
        }
    }
    None
}

fn answer_preflight(origin: &HeaderValue, allowed: bool) -> Response {
    if !allowed {
        let origin = origin.to_str().unwrap_or_default();
        let response = json_error(
            StatusCode::FORBIDDEN,
            &format!(
                "origin {origin} is not allowed; register a redirect URI on it or list it in \"corsOrigins\""
            ),
        );
        return with_header(response, VARY, HeaderValue::from_static("Origin"));
    }
    let mut response = Response::new(Bytes::new());
    *response.status_mut() = StatusCode::NO_CONTENT;
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(VARY, HeaderValue::from_static("Origin"));
    headers.insert("access-control-allow-origin", origin.clone());
    headers.insert(
        "access-control-allow-methods",
        HeaderValue::from_static("GET, POST"),
    );
    headers.insert(
        "access-control-allow-headers",
        HeaderValue::from_static("authorization, content-type"),
    );
    headers.insert(
        "access-control-max-age",
        HeaderValue::from_static(CORS_PREFLIGHT_MAX_AGE),
    );
    response
}

fn path_and_query(request: &Request) -> String {
    request
        .uri()
        .path_and_query()
        .map_or_else(|| "/".to_owned(), ToString::to_string)
}

fn form_value(form: &[(String, String)], name: &str) -> Option<String> {
    form.iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.clone())
}

fn query_value(uri: &Uri, name: &str) -> Option<String> {
    form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes())
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

fn safe(value: Option<&str>) -> String {
    safe_return_to(value, "/", &SafeReturnToOptions::default()).to_owned()
}

/// The sign-in page with a fresh form token.
fn login_page_for(
    state: &State,
    config: &DevIdpConfig,
    quick_sign_in: bool,
    return_to: &str,
    error: Option<&str>,
) -> String {
    let form_token = lock(&state.form_tokens).issue(FormPurpose::Login);
    login_page(&LoginPage {
        return_to,
        users: &config.users,
        quick_sign_in,
        form_token: &form_token,
        error,
    })
}

/// Whether two return-to paths name the same request.
fn same_return_to(left: &str, right: &str) -> bool {
    let parse = |value: &str| {
        url::Url::parse("http://idp.invalid")
            .and_then(|base| base.join(value))
            .ok()
    };
    match (parse(left), parse(right)) {
        (Some(left), Some(right)) => {
            left.origin() == right.origin()
                && left.path() == right.path()
                && left.query() == right.query()
        }
        _ => false,
    }
}

/// Signs in the browser's session user, or answers the sign-in page.
struct SignIn<'a> {
    state: &'a State,
    config: &'a DevIdpConfig,
    quick_sign_in: bool,
}

#[async_trait]
impl AuthenticateUser<Idp, Context> for SignIn<'_> {
    async fn authenticate(
        &self,
        request: &Request,
        _context: &Context,
        authentication: &AuthorizeAuthentication<'_, Idp>,
    ) -> Result<Authentication<Idp>, ServiceError> {
        let return_to = path_and_query(request);
        let session = read_cookie(request.headers(), SESSION_COOKIE)
            .and_then(|id| lock(&self.state.sessions).get(&id).cloned());
        if let Some(session) = session
            && let Some(user) = self.state.users.get(&session.user_id).await?
        {
            let context = AuthenticationContext {
                auth_time: Some(session.auth_time),
                ..AuthenticationContext::default()
            };
            let reauthenticated = session.signed_in_for.as_deref() == Some(return_to.as_str())
                && now_seconds().saturating_sub(session.auth_time)
                    <= REAUTHENTICATION_WINDOW_SECONDS;
            let outcome = AuthenticationOutcome::new(Some(context.clone()), reauthenticated);
            if satisfies_authentication_request(
                &authentication.request,
                &outcome,
                SystemTime::now(),
            ) {
                let mut authenticated = Authenticated::new(user);
                authenticated.authentication_context = Some(context);
                authenticated.reauthenticated = reauthenticated;
                return Ok(Authentication::Authenticated(authenticated));
            }
        }
        Ok(Authentication::Respond(html_response(
            login_page_for(
                self.state,
                self.config,
                self.quick_sign_in,
                &return_to,
                None,
            ),
            StatusCode::OK,
        )))
    }
}

/// Approves every request, including one with `prompt=consent`.
struct GrantConsent;

#[async_trait]
impl HandleConsent<Idp, Context> for GrantConsent {
    async fn consent(
        &self,
        _request: &Request,
        _context: &Context,
        _scope: Option<&Scope>,
        _user: &IdpUser,
        _authentication: &AuthorizeAuthentication<'_, Idp>,
    ) -> Result<Consent, ServiceError> {
        Ok(Consent::Approved { scope: None })
    }
}

/// Asks the signed-in user to approve the client, once per decision.
struct AskConsent<'a> {
    state: &'a State,
}

#[async_trait]
impl HandleConsent<Idp, Context> for AskConsent<'_> {
    async fn consent(
        &self,
        request: &Request,
        _context: &Context,
        _scope: Option<&Scope>,
        user: &IdpUser,
        authentication: &AuthorizeAuthentication<'_, Idp>,
    ) -> Result<Consent, ServiceError> {
        let client_id = authentication.client.id();
        let return_to = path_and_query(request);
        if let Some(id) = read_cookie(request.headers(), CONSENT_COOKIE)
            && let Some(decision) = lock(&self.state.consents).remove(&id)
            && decision.user_id == user.id
            && decision.client_id == client_id
            && same_return_to(&decision.return_to, &return_to)
            && now_seconds().saturating_sub(decision.created_at) <= CONSENT_LIFETIME_SECONDS
        {
            return Ok(if decision.approved {
                Consent::Approved { scope: None }
            } else {
                Consent::Denied
            });
        }
        let Some(session_id) = read_cookie(request.headers(), SESSION_COOKIE) else {
            return Ok(Consent::Denied);
        };
        let scope = authentication.requested_scope.map(ToString::to_string);
        let form_token = lock(&self.state.form_tokens).issue(FormPurpose::Consent {
            session_id,
            return_to: return_to.clone(),
        });
        Ok(Consent::Respond(html_response(
            consent_page(
                client_id,
                scope.as_deref(),
                &user.username,
                &return_to,
                &form_token,
            ),
            StatusCode::OK,
        )))
    }
}

/// Signs in the user the admin API names.
struct AsUser(IdpUser);

#[async_trait]
impl AuthenticateUser<Idp, Context> for AsUser {
    async fn authenticate(
        &self,
        _request: &Request,
        _context: &Context,
        _authentication: &AuthorizeAuthentication<'_, Idp>,
    ) -> Result<Authentication<Idp>, ServiceError> {
        Ok(Authentication::Authenticated(Authenticated::new(
            self.0.clone(),
        )))
    }
}

fn parse_form(body: &[u8]) -> Vec<(String, String)> {
    form_urlencoded::parse(body).into_owned().collect()
}

fn read_json_body(body: &[u8]) -> Result<Map<String, Value>, Failure> {
    let text = String::from_utf8_lossy(body);
    if text.trim().is_empty() {
        return Ok(Map::new());
    }
    match serde_json::from_str::<Value>(&text) {
        Ok(Value::Object(object)) => Ok(object),
        Ok(_) => Err(Failure::bad_request("body must be a JSON object")),
        Err(_) => Err(Failure::bad_request("body is not valid JSON")),
    }
}

impl Provider {
    fn state(&self) -> Arc<State> {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn max_body_bytes(&self) -> usize {
        self.state().server.max_body_bytes()
    }

    fn checked_body<'a>(&self, request: &'a Request) -> Result<&'a [u8], Failure> {
        let max = self.max_body_bytes();
        if request.body().len() > max {
            return Err(Failure {
                status: StatusCode::PAYLOAD_TOO_LARGE,
                message: format!("request body exceeds {max} bytes"),
            });
        }
        Ok(request.body())
    }

    async fn current_user(&self, state: &State, request: &Request) -> Option<IdpUser> {
        let session = read_cookie(request.headers(), SESSION_COOKIE)
            .and_then(|id| lock(&state.sessions).get(&id).cloned())?;
        state.users.get(&session.user_id).await.ok().flatten()
    }

    async fn login_submission(
        &self,
        state: &State,
        request: &Request,
    ) -> Result<Response, Failure> {
        let form = parse_form(self.checked_body(request)?);
        let return_to = safe(form_value(&form, "return_to").as_deref());
        let purpose = lock(&state.form_tokens).take(form_value(&form, "form_token").as_deref());
        if purpose != Some(FormPurpose::Login) {
            return Ok(html_response(
                login_page_for(
                    state,
                    &self.config,
                    self.quick_sign_in,
                    &return_to,
                    Some(
                        "This sign-in form expired or was not issued by this server. Sign in again.",
                    ),
                ),
                StatusCode::FORBIDDEN,
            ));
        }
        let quick = form_value(&form, "as").filter(|name| !name.is_empty());
        let (user, error) = match quick {
            Some(_) if !self.quick_sign_in => (
                None,
                "One-click sign-in is off because this server is not bound to loopback. Enter the password.".to_owned(),
            ),
            Some(username) => match state.users.find_by_username(&username) {
                Some(user) => (Some(user), String::new()),
                None => (None, format!("No seeded user named \"{username}\".")),
            },
            None => {
                let user = match (form_value(&form, "username"), form_value(&form, "password")) {
                    (Some(username), Some(password)) => {
                        state.users.get_authenticated(&username, &password).await?
                    }
                    _ => None,
                };
                (user, "Unknown username or password.".to_owned())
            }
        };
        let Some(user) = user else {
            return Ok(html_response(
                login_page_for(
                    state,
                    &self.config,
                    self.quick_sign_in,
                    &return_to,
                    Some(&error),
                ),
                StatusCode::UNAUTHORIZED,
            ));
        };
        let id = random_token(16);
        lock(&state.sessions).insert(id.clone(), Session::new(user.id, Some(return_to.clone())));
        Ok(redirect(
            &return_to,
            Some(cookie(SESSION_COOKIE, &id, None)),
        ))
    }

    async fn consent_submission(
        &self,
        state: &State,
        request: &Request,
    ) -> Result<Response, Failure> {
        let Some(user) = self.current_user(state, request).await else {
            return Ok(redirect("/login", None));
        };
        let form = parse_form(self.checked_body(request)?);
        let return_to = safe(form_value(&form, "return_to").as_deref());
        let target = return_to.parse::<Uri>().ok();
        let client_id = target
            .as_ref()
            .filter(|target| target.path() == "/authorize")
            .and_then(|target| query_value(target, "client_id"))
            .filter(|id| !id.is_empty());
        let Some(client_id) = client_id else {
            return Ok(html_response(
                message_page("Invalid consent request", "Start again from your app."),
                StatusCode::BAD_REQUEST,
            ));
        };
        let purpose = lock(&state.form_tokens).take(form_value(&form, "form_token").as_deref());
        let session_id = read_cookie(request.headers(), SESSION_COOKIE);
        let issued_here = matches!(
            (&purpose, &session_id),
            (Some(FormPurpose::Consent { session_id: issued_to, return_to: issued_for }), Some(session_id))
                if issued_to == session_id && same_return_to(issued_for, &return_to)
        );
        if !issued_here {
            return Ok(html_response(
                message_page(
                    "Consent form expired",
                    "This consent form expired or was not issued for this request. Start again from your app.",
                ),
                StatusCode::FORBIDDEN,
            ));
        }
        let id = random_token(16);
        lock(&state.consents).insert(
            id.clone(),
            ConsentDecision {
                user_id: user.id,
                client_id,
                return_to: return_to.clone(),
                created_at: now_seconds(),
                approved: form_value(&form, "decision").as_deref() == Some("approve"),
            },
        );
        Ok(redirect(
            &return_to,
            Some(cookie(CONSENT_COOKIE, &id, Some(CONSENT_LIFETIME_SECONDS))),
        ))
    }

    /// Whether the logout names its relying party: by `client_id`, or by an
    /// `id_token_hint` this provider signed.
    async fn names_client(&self, params: &[(String, String)]) -> bool {
        if form_value(params, "client_id").is_some_and(|id| !id.is_empty()) {
            return true;
        }
        let Some(hint) = form_value(params, "id_token_hint").filter(|hint| !hint.is_empty()) else {
            return false;
        };
        let header: Option<Map<String, Value>> = hint
            .split('.')
            .next()
            .and_then(|part| base64url_decode(part).ok())
            .and_then(|bytes| serde_json::from_slice(&bytes).ok());
        let Some(header) = header else {
            return false;
        };
        let typ_is_jwt = match header.get("typ") {
            None => true,
            Some(Value::String(typ)) => typ.eq_ignore_ascii_case("jwt"),
            Some(_) => false,
        };
        if !typ_is_jwt {
            return false;
        }
        let key = match header.get("kid").and_then(Value::as_str) {
            Some(kid) => self.signing_keys.public_jwks().await.ok().and_then(|jwks| {
                jwks.keys
                    .into_iter()
                    .find(|jwk| jwk.get("kid").and_then(Value::as_str) == Some(kid))
            }),
            None => self
                .signing_keys
                .signing_key(None)
                .await
                .ok()
                .map(|key| key.public_jwk().clone()),
        };
        let Some(key) = key else {
            return false;
        };
        verify_jwt(
            &hint,
            &key,
            &VerifyJwtOptions::default().ignoring_expiration(),
        )
        .is_some_and(|claims| claims.get("iss").and_then(Value::as_str) == Some(&self.issuer))
    }

    async fn end_session(&self, state: &State, request: &Request) -> Result<Response, Failure> {
        let mut params = if request.method() == Method::POST {
            parse_form(self.checked_body(request)?)
        } else {
            form_urlencoded::parse(request.uri().query().unwrap_or_default().as_bytes())
                .into_owned()
                .collect()
        };
        let requested =
            form_value(&params, "post_logout_redirect_uri").filter(|uri| !uri.is_empty());
        if let Some(requested) = &requested
            && !self.names_client(&params).await
            && let Some(registrant) = self
                .config
                .clients
                .iter()
                .find(|client| client.post_logout_redirect_uris().contains(requested))
        {
            params.retain(|(key, _)| key != "client_id");
            params.push(("client_id".to_owned(), registrant.id.clone()));
        }
        let query: String = form_urlencoded::Serializer::new(String::new())
            .extend_pairs(&params)
            .finish();
        let uri = format!("{}?{query}", request.uri().path());
        let mut forwarded = Request::new(Bytes::new());
        *forwarded.uri_mut() = uri
            .parse()
            .map_err(|_| Failure::bad_request("invalid logout request"))?;
        *forwarded.headers_mut() = request.headers().clone();
        forwarded.headers_mut().remove(CONTENT_TYPE);
        forwarded.headers_mut().remove(CONTENT_LENGTH);
        let response = state.server.handle_end_session_request(&forwarded).await;
        if response.status() == StatusCode::FOUND {
            let (mut parts, body) = response.into_parts();
            parts.status = StatusCode::SEE_OTHER;
            return Ok(Response::from_parts(parts, body));
        }
        if response.status() != StatusCode::NO_CONTENT {
            return Ok(response);
        }
        let (parts, _) = response.into_parts();
        let page = if requested.is_some() {
            html_response(
                message_page(
                    "Invalid logout request",
                    "The session was dropped, but post_logout_redirect_uri must exactly match a redirect URI or post-logout redirect URI registered by the client the request names, or by any configured client when it names none.",
                ),
                StatusCode::BAD_REQUEST,
            )
        } else {
            html_response(
                message_page("Signed out", "The session was dropped."),
                StatusCode::OK,
            )
        };
        let (mut page_parts, body) = page.into_parts();
        for (name, value) in &parts.headers {
            if name != CONTENT_TYPE && name != CACHE_CONTROL {
                page_parts.headers.append(name, value.clone());
            }
        }
        Ok(Response::from_parts(page_parts, body))
    }

    async fn requested_user(
        &self,
        state: &State,
        body: &Map<String, Value>,
    ) -> Result<IdpUser, Failure> {
        let user = if let Some(id) = body.get("userId").and_then(Value::as_str) {
            state.users.get(id).await?
        } else if let Some(username) = body.get("username").and_then(Value::as_str) {
            state.users.find_by_username(username)
        } else {
            None
        };
        user.ok_or_else(|| {
            Failure::bad_request("no seeded user matched \"userId\" or \"username\"")
        })
    }

    async fn admin_session(&self, state: &State, request: &Request) -> Result<Response, Failure> {
        let body = read_json_body(self.checked_body(request)?)?;
        let user = self.requested_user(state, &body).await?;
        let id = random_token(16);
        lock(&state.sessions).insert(id.clone(), Session::new(user.id.clone(), None));
        let response = json_response(
            &json!({
                "sessionId": id,
                "cookie": SESSION_COOKIE,
                "user": { "id": user.id, "username": user.username },
            }),
            StatusCode::OK,
        );
        Ok(with_header(
            response,
            SET_COOKIE,
            cookie(SESSION_COOKIE, &id, None),
        ))
    }

    async fn admin_tokens(&self, state: &State, request: &Request) -> Result<Response, Failure> {
        let body = read_json_body(self.checked_body(request)?)?;
        let user = self.requested_user(state, &body).await?;
        let Some(client_id) = body.get("clientId").and_then(Value::as_str) else {
            return Err(Failure::bad_request("\"clientId\" is required"));
        };
        let Some(client) = state.clients.get(client_id).await? else {
            return Err(Failure::bad_request(format!(
                "unknown client \"{client_id}\""
            )));
        };
        if !client.grants.contains(&GrantType::AuthorizationCode) {
            return Err(Failure::bad_request(format!(
                "client \"{}\" is not registered for the authorization_code grant",
                client.id
            )));
        }
        let redirect_uri = match body.get("redirectUri").and_then(Value::as_str) {
            Some(uri) => uri.to_owned(),
            None => client.redirect_uris.first().cloned().ok_or_else(|| {
                Failure::bad_request(format!("client \"{}\" has no redirect URI", client.id))
            })?,
        };
        let scope = body
            .get("scope")
            .and_then(Value::as_str)
            .map_or_else(|| self.config.scopes_supported.join(" "), str::to_owned);
        let verifier = generate_code_verifier();
        let challenge = generate_code_challenge(&verifier);
        let state_value = generate_state();
        let query = form_urlencoded::Serializer::new(String::new())
            .append_pair("response_type", "code")
            .append_pair("client_id", &client.id)
            .append_pair("redirect_uri", &redirect_uri)
            .append_pair("scope", &scope)
            .append_pair("state", &state_value)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256")
            .finish();
        let mut authorize = Request::new(Bytes::new());
        *authorize.uri_mut() = format!("/authorize?{query}")
            .parse()
            .map_err(|_| Failure::bad_request("the authorization request was rejected"))?;
        let authorized = state
            .server
            .handle_authorize_request(&authorize, &AsUser(user), None)
            .await;
        let location = authorized
            .headers()
            .get(LOCATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| url::Url::parse(value).ok())
            .ok_or_else(|| Failure::bad_request("the authorization request was rejected"))?;
        let get = |name: &str| {
            location
                .query_pairs()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.into_owned())
        };
        let Some(code) = get("code") else {
            return Err(Failure::bad_request(
                get("error_description")
                    .or_else(|| get("error"))
                    .unwrap_or_else(|| "the authorization request failed".to_owned()),
            ));
        };
        let body = {
            let mut form = form_urlencoded::Serializer::new(String::new());
            form.append_pair("grant_type", "authorization_code")
                .append_pair("code", &code)
                .append_pair("redirect_uri", &redirect_uri)
                .append_pair("client_id", &client.id)
                .append_pair("code_verifier", &verifier);
            if let Some(secret) = state.secrets.get(&client.id) {
                form.append_pair("client_secret", secret);
            }
            form.finish()
        };
        let mut token = Request::new(Bytes::from(body));
        *token.method_mut() = Method::POST;
        *token.uri_mut() = Uri::from_static("/token");
        token.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        Ok(state.server.handle_token_request(&token).await)
    }

    fn admin_state(&self, state: &State) -> Response {
        let clients: Vec<Value> = self
            .config
            .clients
            .iter()
            .map(|client| {
                json!({
                    "id": client.id,
                    "confidential": client.secret.is_some(),
                    "redirectUris": client.redirect_uris,
                    "grants": client.grants,
                    "accessTokenFormat": match client.access_token_format {
                        config::AccessTokenFormat::Jwt => "jwt",
                        config::AccessTokenFormat::Opaque => "opaque",
                    },
                    "audience": client.jwt_audience(),
                })
            })
            .collect();
        let users: Vec<Value> = self
            .config
            .users
            .iter()
            .map(|user| json!({ "id": user.id, "username": user.username }))
            .collect();
        json_response(
            &json!({
                "issuer": self.issuer,
                "users": users,
                "clients": clients,
                "sessions": lock(&state.sessions).len(),
            }),
            StatusCode::OK,
        )
    }

    fn reset(&self) -> Result<Response, Failure> {
        let fresh = build_state(&self.config, &self.signing_keys, &self.issuer)
            .map_err(Failure::bad_request)?;
        *self.state.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(fresh);
        Ok(json_response(&json!({ "reset": true }), StatusCode::OK))
    }

    async fn route(&self, request: &Request) -> Response {
        let path = request.uri().path();
        if path.starts_with("/__admin/")
            && let Some(rejected) = reject_unauthorized_admin(request, &self.admin_token)
        {
            return rejected;
        }
        match self.route_endpoint(path, request).await {
            Ok(response) => response,
            Err(failure) => json_error(failure.status, &failure.message),
        }
    }

    async fn route_endpoint(&self, path: &str, request: &Request) -> Result<Response, Failure> {
        let state = self.state();
        let server = &state.server;
        let method = request.method();
        let post_only = || Failure {
            status: StatusCode::METHOD_NOT_ALLOWED,
            message: "method must be POST".to_owned(),
        };
        Ok(match path {
            "/" => html_response(
                status_page(&self.issuer, &self.config.users, &self.config.clients),
                StatusCode::OK,
            ),
            "/authorize" => {
                let sign_in = SignIn {
                    state: &state,
                    config: &self.config,
                    quick_sign_in: self.quick_sign_in,
                };
                let ask = AskConsent { state: &state };
                let consent: Option<&dyn HandleConsent<Idp, Context>> = match self.config.consent {
                    ConsentMode::Prompt => Some(&ask),
                    ConsentMode::Auto => Some(&GrantConsent),
                };
                server
                    .handle_authorize_request(request, &sign_in, consent)
                    .await
            }
            "/token" => server.handle_token_request(request).await,
            "/revoke" => server.handle_revocation_request(request).await,
            "/introspect" => server.handle_introspection_request(request).await,
            "/userinfo" => server.handle_userinfo_request(request).await,
            "/jwks" => server.handle_jwks_request(request).await,
            "/.well-known/openid-configuration" => {
                server.handle_oidc_metadata_request(request).await
            }
            "/.well-known/oauth-authorization-server" => {
                server.handle_metadata_request(request).await
            }
            "/login" if method == Method::POST => self.login_submission(&state, request).await?,
            "/login" => html_response(
                login_page_for(
                    &state,
                    &self.config,
                    self.quick_sign_in,
                    &safe(query_value(request.uri(), "return_to").as_deref()),
                    None,
                ),
                StatusCode::OK,
            ),
            "/consent" if method == Method::POST => {
                self.consent_submission(&state, request).await?
            }
            "/consent" => return Err(post_only()),
            "/end_session" | "/logout" => self.end_session(&state, request).await?,
            "/__admin/reset" if method == Method::POST => self.reset()?,
            "/__admin/session" if method == Method::POST => {
                self.admin_session(&state, request).await?
            }
            "/__admin/tokens" if method == Method::POST => {
                self.admin_tokens(&state, request).await?
            }
            "/__admin/reset" | "/__admin/session" | "/__admin/tokens" => return Err(post_only()),
            "/__admin/state" => self.admin_state(&state),
            _ => {
                return Err(Failure {
                    status: StatusCode::NOT_FOUND,
                    message: format!("no route for {path}"),
                });
            }
        })
    }

    /// Answers one request: refuses a `Host` this server does not serve,
    /// adds CORS headers on the endpoints a browser app calls directly, and
    /// the security headers on every response.
    pub(crate) async fn handle(&self, request: &Request) -> Response {
        let mut response = self.answer(request).await;
        add_security_headers(&mut response);
        response
    }

    async fn answer(&self, request: &Request) -> Response {
        if let Some(served) = &self.served_hosts {
            let host = request
                .headers()
                .get(http::header::HOST)
                .and_then(|value| value.to_str().ok())
                .map(str::to_ascii_lowercase)
                .or_else(|| {
                    request
                        .uri()
                        .authority()
                        .map(|a| a.as_str().to_ascii_lowercase())
                });
            if !host.as_ref().is_some_and(|host| served.contains(host)) {
                return json_error(
                    StatusCode::MISDIRECTED_REQUEST,
                    &format!(
                        "this server does not answer for host {}; use its issuer or the address it is bound to",
                        serde_json::Value::from(host.unwrap_or_default())
                    ),
                );
            }
        }
        let path = request.uri().path();
        if !CORS_PATHS.contains(&path) {
            return self.route(request).await;
        }
        let origin = request.headers().get(ORIGIN).cloned();
        let allowed = origin.as_ref().is_some_and(|origin| {
            origin
                .to_str()
                .is_ok_and(|origin| self.cors_origins.contains(origin))
        });
        if let Some(origin) = &origin
            && request.method() == Method::OPTIONS
            && request
                .headers()
                .contains_key("access-control-request-method")
        {
            return answer_preflight(origin, allowed);
        }
        let mut response = self.route(request).await;
        response
            .headers_mut()
            .append(VARY, HeaderValue::from_static("Origin"));
        if let Some(origin) = origin.filter(|_| allowed) {
            response
                .headers_mut()
                .insert("access-control-allow-origin", origin);
        }
        response
    }
}

/// What [`start`] needs.
pub(crate) struct StartOptions {
    pub(crate) config: DevIdpConfig,
    /// One key, or one per algorithm with the default first.
    pub(crate) signing_keys: Vec<SigningKey>,
    /// Generated when `None`.
    pub(crate) admin_token: Option<String>,
    /// Permits a non-loopback bind, which exposes the admin endpoints.
    pub(crate) allow_remote_access: bool,
}

/// A provider listening on a socket, not yet serving.
pub(crate) struct Listening {
    pub(crate) provider: Arc<Provider>,
    pub(crate) listener: tokio::net::TcpListener,
    /// Base URL the server is reachable at.
    pub(crate) url: String,
    /// The bound address.
    pub(crate) address: SocketAddr,
}

impl Listening {
    pub(crate) fn issuer(&self) -> &str {
        &self.provider.issuer
    }

    pub(crate) fn admin_token(&self) -> &str {
        &self.provider.admin_token
    }

    /// Serves until `shutdown` resolves, then drains in-flight requests for
    /// at most `drain_deadline`, or until the future `force` makes resolves
    /// (a second Ctrl-C), whichever comes first.
    pub(crate) async fn serve<Force, Forced>(
        self,
        shutdown: impl std::future::Future<Output = ()> + Send + 'static,
        drain_deadline: Duration,
        force: Force,
    ) -> std::io::Result<()>
    where
        Force: FnOnce() -> Forced,
        Forced: std::future::Future<Output = ()>,
    {
        let (stopping, stopped) = tokio::sync::oneshot::channel::<()>();
        let server = axum::serve(self.listener, router(self.provider))
            .with_graceful_shutdown(async move {
                shutdown.await;
                let _ = stopping.send(());
            })
            .into_future();
        tokio::pin!(server);
        tokio::select! {
            result = &mut server => return result,
            signalled = stopped => {
                if signalled.is_err() {
                    return server.await;
                }
            }
        }
        tokio::select! {
            result = &mut server => result,
            () = tokio::time::sleep(drain_deadline) => Ok(()),
            () = force() => Ok(()),
        }
    }
}

/// The axum router that serves `provider`.
pub(crate) fn router(provider: Arc<Provider>) -> Router {
    Router::new().fallback(move |request: axum::extract::Request| {
        let provider = provider.clone();
        async move {
            let (parts, body) = request.into_parts();
            let limit = provider.max_body_bytes().saturating_add(1);
            let body = match Limited::new(body, limit).collect().await {
                Ok(collected) => collected.to_bytes(),
                Err(_) => {
                    let max = limit.saturating_sub(1);
                    return json_error(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        &format!("request body exceeds {max} bytes"),
                    )
                    .map(Body::from);
                }
            };
            let request = Request::from_parts(parts, body);
            provider.handle(&request).await.map(Body::from)
        }
    })
}

fn bind_host(hostname: &str) -> &str {
    hostname
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(hostname)
}

/// Builds the provider and binds its socket.
///
/// # Errors
///
/// Why it cannot start: a non-loopback bind without `allow_remote_access`,
/// keys or clients the provider cannot sign for, or a failed bind.
pub(crate) async fn start(options: StartOptions) -> Result<Listening, String> {
    let StartOptions {
        config,
        signing_keys,
        admin_token,
        allow_remote_access,
    } = options;
    if let Some(token) = &admin_token
        && token.chars().count() < MIN_ADMIN_TOKEN_LENGTH
    {
        return Err(format!(
            "the admin token must be at least {MIN_ADMIN_TOKEN_LENGTH} characters"
        ));
    }
    let named_loopback = is_loopback_hostname(&config.hostname);
    if !named_loopback && !allow_remote_access {
        return Err(format!(
            "refusing to bind {}: a non-loopback address exposes the admin endpoints, which \
             mint tokens for any seeded user. Pass --unsafe-remote-access if the network \
             really is one you control.",
            config.hostname
        ));
    }
    let signing_keys =
        Arc::new(StaticSigningKeyProvider::new(signing_keys).map_err(|error| message_of(&error))?);
    let listener = tokio::net::TcpListener::bind((bind_host(&config.hostname), config.port))
        .await
        .map_err(|error| {
            format!(
                "could not listen on {}:{} ({error})",
                config.hostname, config.port
            )
        })?;
    let address = listener
        .local_addr()
        .map_err(|error| format!("could not read the listening address ({error})"))?;
    let loopback = address.ip().is_loopback();
    if !loopback && !allow_remote_access {
        return Err(format!(
            "refusing to serve on {}: {} resolved to an address that is not loopback, which \
             exposes the admin endpoints. Pass --unsafe-remote-access if the network really is \
             one you control.",
            address.ip(),
            config.hostname
        ));
    }
    let host = match address.ip() {
        IpAddr::V6(ip) => format!("[{ip}]"),
        IpAddr::V4(ip) => ip.to_string(),
    };
    let url = format!("http://{host}:{}", address.port());
    let issuer = config.issuer.clone().unwrap_or_else(|| {
        let host = if is_wildcard(address.ip()) {
            "localhost"
        } else {
            &host
        };
        format!("http://{host}:{}", address.port())
    });
    check_clients_can_be_signed(&config, &signing_keys, &issuer).await?;
    let state = build_state(&config, &signing_keys, &issuer)?;
    let provider = Arc::new(Provider {
        quick_sign_in: loopback,
        served_hosts: (loopback || !is_wildcard(address.ip()))
            .then(|| served_hosts(&issuer, address, &config.hostname, loopback)),
        cors_origins: config::cors_origins_of(&config),
        config,
        issuer,
        admin_token: admin_token.unwrap_or_else(|| random_token(16)),
        signing_keys,
        state: RwLock::new(Arc::new(state)),
    });
    Ok(Listening {
        provider,
        listener,
        url,
        address,
    })
}

#[cfg(test)]
mod tests;
