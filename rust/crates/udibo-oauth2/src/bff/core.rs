use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use bytes::Bytes;
use futures_channel::oneshot;
use futures_util::FutureExt;
use futures_util::future::{BoxFuture, Shared};
use http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, HOST, HeaderValue, LOCATION, SET_COOKIE, VARY,
    WWW_AUTHENTICATE,
};
use http::request::Parts;
use http::{Method, StatusCode};
use indexmap::IndexMap;
use serde_json::{Value, json};
use url::Url;

use super::auth_request_store::AuthRequestStorageFactory;
use super::config::{
    AuthorizeParamProblem, BackchannelLogout, BffCallbackError, BffConfigError, BffCookieOptions,
    BffPaths, CookieMaxAge, CsrfOptions, OnCallbackError, RESERVED_AUTHORIZE_PARAMS, ResolveOrigin,
    ResolveUser, RotatedCookieGrace, SessionCookieTooLarge, SessionMode, Spawn,
};
use super::cookies::{CookieAttributes, CookieJar, MAX_COOKIE_AGE, SameSite, resolve_cookie_name};
use super::rotated::{Pending, RotatedCookies};
use super::session_store::{
    DEFAULT_SESSION_MAX_AGE, LogoutCriteria, RefreshLease, SessionData, SessionStore,
    with_refresh_lock,
};
use crate::authority::check_request_authority;
use crate::client::{
    AuthRequestRecord, AuthRequestStorage, DirectClient, ExchangeOptions, LoginOptions,
    RecordedMaxAge, RefreshExchangeOptions, SessionState, UserInfoClaims,
    authorize_param_name_refusal,
};
use crate::clock::{Clock, SystemClock};
use crate::crypto::{base64url_decode, base64url_encode, sha256_hash, timing_safe_equal_string};
use crate::error::{ErrorCode, OAuth2Error, ServiceError, error_response};
use crate::secret::SecretString;
use crate::url::encode_uri_component;
use crate::url::{
    LoginContinuationOptions, SafeReturnToOptions, login_continuation, safe_return_to,
};
use crate::{Request, Response};

#[cfg(feature = "resource")]
pub(super) mod protect;
pub(super) mod proxy;

const MAX_SESSION_COOKIE_NAME_VALUE_BYTES: usize = 3900;
const DEFAULT_LOGIN_STATE_TTL: Duration = Duration::from_secs(10 * 60);
const MAX_PENDING_LOGIN_STATES: usize = 3;
const LOGIN_STATE_SEPARATOR: char = '.';
const LOGIN_STATE_SESSION_PREFIX: &str = "s";
const MAX_RECORDED_SESSION_ID_LENGTH: usize = 512;
const AUTH_TIME_LEEWAY_SECONDS: i64 = 60;
const MAX_AGE_ZERO_WINDOW_SECONDS: u64 = 600;
const MAX_ROTATED_COOKIE_HOPS: usize = 4;
const DEFAULT_MAX_RETURN_TO_LENGTH: usize = 2048;
const DEFAULT_REFRESH_SKEW: Duration = Duration::from_secs(30);

/// A backend-for-frontend: the browser holds only a session cookie; the
/// BFF keeps the tokens in its [`SessionStore`], refreshes them, and
/// attaches them to API calls.
///
/// Framework-free: each `handle_*` method takes the request and answers the
/// response, `Set-Cookie` headers included; an adapter such as
/// `udibo-oauth2-axum` mounts them at [`Bff::paths`].
///
/// - `GET`/`POST` login redirects to the authorization server, storing the
///   pending request and binding its `state` to this browser in a
///   short-lived login-state cookie.
/// - `GET` callback requires that cookie, exchanges the code, opens a
///   session and redirects to the app's `return_to` path.
/// - `GET`/`POST` logout ends the session and revokes its refresh token.
/// - `GET` session answers `{ isAuthenticated, user }`, never tokens.
/// - `POST` backchannel receives OIDC back-channel logout, when configured.
///
/// The credentialed surface is CSRF-protected by default; see
/// [`CsrfOptions`].
#[derive(Clone)]
pub struct Bff {
    inner: Arc<Inner>,
}

impl fmt::Debug for Bff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Bff")
            .field("cookie_name", &self.inner.cookie_name)
            .field("paths", &self.inner.paths)
            .field("session_mode", &self.inner.session_mode)
            .finish_non_exhaustive()
    }
}

struct Inner {
    client: Arc<DirectClient>,
    store: Arc<dyn SessionStore>,
    auth_requests: Arc<dyn AuthRequestStorageFactory>,
    spawn: Spawn,
    paths: BffPaths,
    cookie_name: String,
    cookie: CookieAttributes,
    cookie_max_age: Option<Duration>,
    login_state_cookie_name: String,
    login_state: CookieAttributes,
    login_state_ttl: Duration,
    session_max_age: Duration,
    session_mode: SessionMode,
    csrf: Option<CsrfOptions>,
    extra: ExtraParams,
    scope: Option<String>,
    default_return_to: String,
    max_return_to_length: usize,
    resolve_user: Option<Arc<dyn ResolveUser>>,
    on_callback_error: Option<Arc<dyn OnCallbackError>>,
    resolve_origin: Option<ResolveOrigin>,
    derive_redirect_uri: bool,
    rp_initiated_logout: bool,
    backchannel: Option<BackchannelLogout>,
    refresh_skew: Duration,
    rotated: Option<RotatedCookies>,
    stateless_store: bool,
    clock: Arc<dyn Clock>,
    refreshes: Mutex<HashMap<String, Shared<BoxFuture<'static, RefreshOutcome>>>>,
    warned_logout_is_local_only: AtomicBool,
    warned_no_refresh_lock: AtomicBool,
}

struct ExtraParams {
    fixed: IndexMap<String, String>,
    forwarded: Vec<String>,
    max_age: Option<u64>,
    scope_forwarded: bool,
}

/// Builds a [`Bff`]; [`Bff::builder`].
#[must_use]
pub struct BffBuilder {
    client: Arc<DirectClient>,
    store: Arc<dyn SessionStore>,
    auth_requests: Arc<dyn AuthRequestStorageFactory>,
    spawn: Option<Spawn>,
    session_max_age: Duration,
    login_state_ttl: Duration,
    session_mode: SessionMode,
    cookie: BffCookieOptions,
    csrf: CsrfOptions,
    rp_initiated_logout: bool,
    backchannel: Option<BackchannelLogout>,
    paths: BffPaths,
    scope: Option<String>,
    extra_params: IndexMap<String, String>,
    forwarded_params: Vec<String>,
    default_return_to: Option<String>,
    max_return_to_length: Option<usize>,
    resolve_user: Option<Arc<dyn ResolveUser>>,
    on_callback_error: Option<Arc<dyn OnCallbackError>>,
    refresh_skew: Duration,
    rotated_cookie_grace: Option<RotatedCookieGrace>,
    resolve_origin: Option<ResolveOrigin>,
    derive_redirect_uri: bool,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for BffBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BffBuilder")
            .field("paths", &self.paths)
            .field("session_mode", &self.session_mode)
            .finish_non_exhaustive()
    }
}

impl Bff {
    /// A builder over `client` (constructed with a client secret and
    /// without DPoP), the session store, and where pending sign-ins live.
    ///
    /// Neither store has a default because the right one depends on how
    /// many instances serve the app: [`EncryptedCookieSessionStore`] and
    /// [`EncryptedCookieAuthRequestStorage`] work across instances with no
    /// server-side storage; a store over a shared database adds revocation
    /// and back-channel logout; the memory ones suit one process.
    ///
    /// [`EncryptedCookieSessionStore`]: super::EncryptedCookieSessionStore
    /// [`EncryptedCookieAuthRequestStorage`]: super::EncryptedCookieAuthRequestStorage
    pub fn builder(
        client: Arc<DirectClient>,
        session_store: Arc<dyn SessionStore>,
        auth_request_storage: Arc<dyn AuthRequestStorageFactory>,
    ) -> BffBuilder {
        BffBuilder {
            client,
            store: session_store,
            auth_requests: auth_request_storage,
            spawn: None,
            session_max_age: DEFAULT_SESSION_MAX_AGE,
            login_state_ttl: DEFAULT_LOGIN_STATE_TTL,
            session_mode: SessionMode::Own,
            cookie: BffCookieOptions::default(),
            csrf: CsrfOptions::default(),
            rp_initiated_logout: false,
            backchannel: None,
            paths: BffPaths::default(),
            scope: None,
            extra_params: IndexMap::new(),
            forwarded_params: Vec::new(),
            default_return_to: None,
            max_return_to_length: Some(DEFAULT_MAX_RETURN_TO_LENGTH),
            resolve_user: None,
            on_callback_error: None,
            refresh_skew: DEFAULT_REFRESH_SKEW,
            rotated_cookie_grace: Some(RotatedCookieGrace::default()),
            resolve_origin: None,
            derive_redirect_uri: false,
            clock: Arc::new(SystemClock),
        }
    }
}

impl BffBuilder {
    /// Sets how refreshes run detached from the request; required.
    pub fn spawn(mut self, spawn: Spawn) -> Self {
        self.spawn = Some(spawn);
        self
    }

    /// Sets how long a session lives, from its creation; 14 days by
    /// default, at most 400. In [`SessionMode::Own`] a session older than
    /// this is destroyed when read, and the cookie's `Max-Age` defaults to
    /// it.
    pub fn session_max_age(mut self, max_age: Duration) -> Self {
        self.session_max_age = max_age;
        self
    }

    /// Sets how long a started sign-in can complete, the login-state
    /// cookie's `Max-Age`; 10 minutes, the client's default too. Raise both
    /// together.
    pub fn login_state_ttl(mut self, ttl: Duration) -> Self {
        self.login_state_ttl = ttl;
        self
    }

    /// Sets who owns the session record; [`SessionMode::Own`] by default.
    pub fn session_mode(mut self, mode: SessionMode) -> Self {
        self.session_mode = mode;
        self
    }

    /// Sets the session cookie's attributes.
    pub fn cookie(mut self, cookie: BffCookieOptions) -> Self {
        self.cookie = cookie;
        self
    }

    /// Sets the CSRF check; on with an `x-csrf` header by default.
    pub fn csrf(mut self, csrf: CsrfOptions) -> Self {
        self.csrf = csrf;
        self
    }

    /// Ends the authorization server's session too at logout, redirecting
    /// to its end-session endpoint when the client knows one.
    pub fn rp_initiated_logout(mut self, enabled: bool) -> Self {
        self.rp_initiated_logout = enabled;
        self
    }

    /// Receives OIDC back-channel logout at [`BffPaths::backchannel`].
    pub fn backchannel_logout(mut self, backchannel: BackchannelLogout) -> Self {
        self.backchannel = Some(backchannel);
        self
    }

    /// Sets the endpoint paths.
    pub fn paths(mut self, paths: BffPaths) -> Self {
        self.paths = paths;
        self
    }

    /// Sets the scope every sign-in requests; a browser cannot change it
    /// unless `scope` is forwarded.
    pub fn scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = Some(scope.into());
        self
    }

    /// Adds a parameter every authorize request carries, fixed here so no
    /// browser can change it. A pinned `max_age` makes the callback check
    /// the ID token's `auth_time` (OIDC Core §3.1.3.7).
    pub fn extra_param(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.extra_params.insert(name.into(), value.into());
        self
    }

    /// Lets the login URL's query choose this authorize parameter. What a
    /// browser puts there reaches the authorization server verbatim; list
    /// only names whose every value you would accept. `acr_values` and
    /// `max_age` are refused.
    pub fn forwarded_param(mut self, name: impl Into<String>) -> Self {
        self.forwarded_params.push(name.into());
        self
    }

    /// Sets where the browser goes when it names no safe `return_to`; `/`
    /// by default.
    pub fn default_return_to(mut self, return_to: impl Into<String>) -> Self {
        self.default_return_to = Some(return_to.into());
        self
    }

    /// Sets the longest `return_to` kept, in UTF-16 units; 2048 by
    /// default, `None` for no limit.
    pub fn max_return_to_length(mut self, max: Option<usize>) -> Self {
        self.max_return_to_length = max;
        self
    }

    /// Enriches the session's user at the callback.
    pub fn resolve_user(mut self, resolve: Arc<dyn ResolveUser>) -> Self {
        self.resolve_user = Some(resolve);
        self
    }

    /// Answers a failed callback, such as with a redirect.
    pub fn on_callback_error(mut self, hook: Arc<dyn OnCallbackError>) -> Self {
        self.on_callback_error = Some(hook);
        self
    }

    /// Sets how close to expiry an access token is refreshed; 30 seconds.
    pub fn refresh_skew(mut self, skew: Duration) -> Self {
        self.refresh_skew = skew;
        self
    }

    /// Sets the rotated-cookie grace, `None` to turn it off; 10 seconds
    /// and 1000 entries by default.
    pub fn rotated_cookie_grace(mut self, grace: Option<RotatedCookieGrace>) -> Self {
        self.rotated_cookie_grace = grace;
        self
    }

    /// Resolves the origin the browser reached, per request.
    pub fn resolve_origin(mut self, resolve: ResolveOrigin) -> Self {
        self.resolve_origin = Some(resolve);
        self
    }

    /// Derives `redirect_uri` from the origin and the callback path instead
    /// of the client's configured one.
    pub fn derive_redirect_uri(mut self, derive: bool) -> Self {
        self.derive_redirect_uri = derive;
        self
    }

    /// Sets the time source.
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Validates the configuration.
    ///
    /// # Errors
    ///
    /// A [`BffConfigError`] for a missing spawn, a DPoP client, a client
    /// that cannot verify ID tokens, a cookie no
    /// browser accepts, paths outside the base, a session cookie shorter
    /// than the session, a zero or over-400-day duration, a store whose
    /// maximum age is zero, back-channel logout over a stateless store, or
    /// an authorize parameter the login flow reserves.
    pub fn build(self) -> Result<Bff, BffConfigError> {
        let spawn = self.spawn.ok_or(BffConfigError::MissingSpawn)?;
        if self.client.uses_dpop() {
            return Err(BffConfigError::DpopClient);
        }
        if !self.client.verifies_id_tokens() {
            return Err(BffConfigError::UnverifiedIdTokens);
        }
        let paths = resolve_paths(self.paths, self.backchannel.is_some())?;
        let mut cookie = CookieAttributes::resolve(&self.cookie.cookie, SameSite::Lax);
        cookie.http_only = self.cookie.http_only.unwrap_or(true);
        let cookie_name = resolve_cookie_name(
            &self.cookie.cookie,
            &cookie,
            "oauth2_session",
            "the session would silently never persist",
        )?;
        let mut login_state = CookieAttributes::resolve(&self.cookie.cookie, SameSite::Lax);
        login_state.same_site = SameSite::Lax;
        let login_state_cookie_name = resolve_cookie_name(
            &super::cookies::CookieOptions {
                name: None,
                same_site: None,
                ..self.cookie.cookie.clone()
            },
            &login_state,
            "oauth2_login_state",
            "every sign-in would fail at the callback",
        )?;
        positive("login_state_ttl", self.login_state_ttl)?;
        let session_max_age = positive("session_max_age", self.session_max_age)?;
        if self.max_return_to_length == Some(0) {
            return Err(BffConfigError::Zero {
                field: "max_return_to_length",
            });
        }
        let store_max_age = self.store.max_age();
        if store_max_age.is_some_and(|age| age.is_zero()) {
            return Err(BffConfigError::ZeroStoreMaxAge);
        }
        let cookie_max_age = match (self.session_mode, self.cookie.max_age) {
            (_, Some(CookieMaxAge::Session)) | (SessionMode::Shared, None) => None,
            (_, Some(CookieMaxAge::Duration(age))) => Some(positive("cookie max_age", age)?),
            (SessionMode::Own, None) => Some(session_max_age),
        };
        if self.session_mode == SessionMode::Own
            && let Some(cookie_age) = cookie_max_age
        {
            let session_age = session_max_age.max(store_max_age.unwrap_or_default());
            let cookie_seconds = ceil_seconds(cookie_age);
            let session_seconds = ceil_seconds(session_age);
            if cookie_seconds < session_seconds {
                return Err(BffConfigError::CookieShorterThanSession {
                    cookie_seconds,
                    session_seconds,
                    store_drives_it: store_max_age.unwrap_or_default() > session_max_age,
                });
            }
        }
        if let Some(backchannel) = &self.backchannel {
            if backchannel.max_body_bytes == 0 {
                return Err(BffConfigError::Zero {
                    field: "backchannel max_body_bytes",
                });
            }
            if self.store.backchannel_logout().is_none() {
                return Err(BffConfigError::BackchannelNeedsStatefulStore);
            }
        }
        let rotated = match self.rotated_cookie_grace {
            None => None,
            Some(grace) => {
                positive("rotated_cookie_grace ttl", grace.ttl)?;
                if grace.max_entries == 0 {
                    return Err(BffConfigError::Zero {
                        field: "rotated_cookie_grace max_entries",
                    });
                }
                Some(RotatedCookies::new(
                    grace.ttl,
                    grace.max_entries,
                    self.clock.clone(),
                ))
            }
        };
        let extra = resolve_extra_params(
            self.extra_params,
            self.forwarded_params,
            self.scope.is_some(),
        )?;
        let stateless_store = self.store.keeps_session_in_cookie();
        Ok(Bff {
            inner: Arc::new(Inner {
                client: self.client,
                store: self.store,
                auth_requests: self.auth_requests,
                spawn,
                paths,
                cookie_name,
                cookie,
                cookie_max_age,
                login_state_cookie_name,
                login_state,
                login_state_ttl: self.login_state_ttl,
                session_max_age,
                session_mode: self.session_mode,
                csrf: self.csrf.enabled.then(|| CsrfOptions {
                    header_name: self.csrf.header_name.to_ascii_lowercase(),
                    ..self.csrf
                }),
                extra,
                scope: self.scope,
                default_return_to: self.default_return_to.unwrap_or_else(|| "/".to_owned()),
                max_return_to_length: self.max_return_to_length.unwrap_or(usize::MAX),
                resolve_user: self.resolve_user,
                on_callback_error: self.on_callback_error,
                resolve_origin: self.resolve_origin,
                derive_redirect_uri: self.derive_redirect_uri,
                rp_initiated_logout: self.rp_initiated_logout,
                backchannel: self.backchannel,
                refresh_skew: self.refresh_skew,
                rotated,
                stateless_store,
                clock: self.clock,
                refreshes: Mutex::default(),
                warned_logout_is_local_only: AtomicBool::new(false),
                warned_no_refresh_lock: AtomicBool::new(false),
            }),
        })
    }
}

fn ceil_seconds(duration: Duration) -> u64 {
    duration.as_secs() + u64::from(duration.subsec_nanos() > 0)
}

fn positive(field: &'static str, duration: Duration) -> Result<Duration, BffConfigError> {
    if duration.is_zero() {
        return Err(BffConfigError::Duration {
            field,
            problem: "must be longer than zero",
        });
    }
    if duration > MAX_COOKIE_AGE {
        return Err(BffConfigError::Duration {
            field,
            problem: "must not exceed 400 days: browsers cap cookie lifetimes there",
        });
    }
    Ok(duration)
}

fn resolve_paths(paths: BffPaths, backchannel_mounted: bool) -> Result<BffPaths, BffConfigError> {
    let base_path = paths.base_path.trim_end_matches('/').to_owned();
    let resolved = BffPaths {
        base_path: base_path.clone(),
        ..paths
    };
    check_route_paths(&resolved, backchannel_mounted)?;
    if base_path.is_empty() {
        return Ok(resolved);
    }
    let prefix = format!("{base_path}/");
    let stray: Vec<String> = mounted_routes(&resolved, backchannel_mounted)
        .into_iter()
        .filter(|(_, path)| !path.starts_with(&prefix))
        .map(|(name, path)| format!("{name} ({path:?})"))
        .collect();
    if stray.is_empty() {
        Ok(resolved)
    } else {
        Err(BffConfigError::StrayPaths { base_path, stray })
    }
}

fn mounted_routes(paths: &BffPaths, backchannel_mounted: bool) -> Vec<(&'static str, &str)> {
    let mut routes = vec![
        ("login", paths.login.as_str()),
        ("callback", &paths.callback),
        ("logout", &paths.logout),
        ("session", &paths.session),
    ];
    if backchannel_mounted {
        routes.push(("backchannel", &paths.backchannel));
    }
    routes
}

fn check_route_paths(paths: &BffPaths, backchannel_mounted: bool) -> Result<(), BffConfigError> {
    if !paths.base_path.is_empty() && !paths.base_path.starts_with('/') {
        return Err(BffConfigError::Path {
            name: "base_path",
            problem: "must start with \"/\" (or be \"\")",
        });
    }
    let mounted = mounted_routes(paths, backchannel_mounted);
    for (index, (name, path)) in mounted.iter().enumerate() {
        if !path.starts_with('/') {
            return Err(BffConfigError::Path {
                name,
                problem: "must start with \"/\"",
            });
        }
        if mounted
            .iter()
            .take(index)
            .any(|(_, earlier)| earlier.trim_end_matches('/') == path.trim_end_matches('/'))
        {
            return Err(BffConfigError::Path {
                name,
                problem: "repeats the path of another route",
            });
        }
    }
    Ok(())
}

fn check_param_name(option: &'static str, name: &str) -> Result<(), BffConfigError> {
    let refusal = authorize_param_name_refusal(name);
    let problem = if refusal == Some("malformed") {
        Some(AuthorizeParamProblem::Malformed)
    } else if RESERVED_AUTHORIZE_PARAMS
        .iter()
        .any(|reserved| reserved.eq_ignore_ascii_case(name))
    {
        Some(AuthorizeParamProblem::Reserved)
    } else {
        None
    };
    match problem {
        None => Ok(()),
        Some(problem) => Err(BffConfigError::AuthorizeParam {
            option,
            name: name.to_owned(),
            problem,
        }),
    }
}

fn resolve_extra_params(
    fixed: IndexMap<String, String>,
    forwarded: Vec<String>,
    scope_set: bool,
) -> Result<ExtraParams, BffConfigError> {
    let mut pinned_by_folded: HashMap<String, String> = HashMap::new();
    let mut max_age: Option<u64> = None;
    for (name, value) in &fixed {
        check_param_name("extra_params", name)?;
        let folded = name.to_ascii_lowercase();
        if folded == "scope" && scope_set {
            return Err(BffConfigError::AuthorizeParam {
                option: "extra_params",
                name: name.clone(),
                problem: AuthorizeParamProblem::ScopeSetTwice,
            });
        }
        if folded == "max_age" && !value.is_empty() {
            let seconds = (value.bytes().all(|byte| byte.is_ascii_digit()))
                .then(|| value.parse::<u64>().ok())
                .flatten()
                .filter(|seconds| *seconds <= 9_007_199_254_740_991)
                .ok_or_else(|| BffConfigError::MaxAgeNotInteger {
                    name: name.clone(),
                    value: value.clone(),
                })?;
            max_age = Some(max_age.map_or(seconds, |current| current.min(seconds)));
        }
        pinned_by_folded.insert(folded, name.clone());
    }
    for name in &forwarded {
        check_param_name("forwarded_params", name)?;
        let folded = name.to_ascii_lowercase();
        if folded == "acr_values" || folded == "max_age" {
            return Err(BffConfigError::AuthorizeParam {
                option: "forwarded_params",
                name: name.clone(),
                problem: AuthorizeParamProblem::AuthenticationControl,
            });
        }
        if let Some(pinned) = pinned_by_folded.get(&folded) {
            return Err(BffConfigError::AuthorizeParam {
                option: "forwarded_params",
                name: name.clone(),
                problem: AuthorizeParamProblem::ForwardedAndPinned(pinned.clone()),
            });
        }
    }
    let scope_forwarded = forwarded
        .iter()
        .any(|name| name.eq_ignore_ascii_case("scope"));
    Ok(ExtraParams {
        fixed,
        forwarded,
        max_age,
        scope_forwarded,
    })
}

#[derive(Clone, Debug)]
struct SessionEntry {
    cookie_value: SecretString,
    data: SessionData,
}

enum Resolution {
    Active(Box<SessionEntry>),
    Anonymous,
    Unavailable,
}

/// Only `Revoked` ends a session: a network blip, 5xx or 429 must not.
#[derive(Clone, Debug)]
enum RefreshOutcome {
    Refreshed(Box<SessionEntry>),
    Revoked,
    Unavailable,
}

#[derive(Debug, Default)]
struct LoginState {
    hashes: Vec<String>,
    session: Option<SecretString>,
}

/// What [`Bff::attach_token`] decided.
#[derive(Debug)]
#[non_exhaustive]
pub enum AttachToken {
    /// Pass the request on: it carries `Authorization: Bearer` when a
    /// session was found. Append `set_cookies` to whatever response the
    /// app answers with; a refresh may have replaced the session cookie.
    Continue {
        /// `Set-Cookie` headers for the eventual response.
        set_cookies: Vec<HeaderValue>,
    },
    /// Answer with this response instead: a CSRF refusal, a refresh that
    /// could not run, or a session too large for its cookie.
    Respond(Response),
}

/// What [`Bff::read_session`] found, for an app rendering its own pages.
#[derive(Debug)]
#[non_exhaustive]
pub struct SessionRead {
    /// The session as the session probe reports it.
    pub state: SessionState,
    /// `Set-Cookie` headers for the response, such as clearing a session
    /// past its maximum age.
    pub set_cookies: Vec<HeaderValue>,
}

enum CallbackFailure {
    Refusal(BffCallbackError),
    TooLarge(SessionCookieTooLarge),
    Failed(OAuth2Error),
}

impl From<OAuth2Error> for CallbackFailure {
    fn from(error: OAuth2Error) -> Self {
        Self::Failed(error)
    }
}

impl Bff {
    /// The session cookie's name.
    pub fn cookie_name(&self) -> &str {
        &self.inner.cookie_name
    }

    /// The login-state cookie's name, which a test driving sign-in by hand
    /// must carry from the login response into the callback request.
    pub fn login_state_cookie_name(&self) -> &str {
        &self.inner.login_state_cookie_name
    }

    /// The CSRF header required on credentialed requests, lowercased, or
    /// `None` when the check is off.
    pub fn csrf_header_name(&self) -> Option<&str> {
        self.inner
            .csrf
            .as_ref()
            .map(|csrf| csrf.header_name.as_str())
    }

    /// The session store, for test helpers that seed a session.
    pub fn session_store(&self) -> &Arc<dyn SessionStore> {
        &self.inner.store
    }

    /// The time source.
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.inner.clock
    }

    /// The endpoint paths, the base path resolved.
    pub fn paths(&self) -> &BffPaths {
        &self.inner.paths
    }

    /// Whether back-channel logout is configured, so an adapter mounts its
    /// receiver.
    pub fn has_backchannel_logout(&self) -> bool {
        self.inner.backchannel.is_some()
    }

    /// The largest back-channel logout body the receiver reads
    /// ([`BackchannelLogout::max_body_bytes`]), so an adapter stops
    /// reading one byte past it; `None` without back-channel logout.
    pub fn backchannel_max_body_bytes(&self) -> Option<usize> {
        self.inner
            .backchannel
            .as_ref()
            .map(|backchannel| backchannel.max_body_bytes)
    }

    /// The URL that (re)starts sign-in toward `return_to`, for an app that
    /// owns its login page: an in-flight authorize URL is returned so the
    /// flow resumes, anything else becomes `{login}?return_to=...`. Always
    /// a safe same-origin path. An issuer-only client that has not
    /// discovered yet treats every value as a fresh login.
    pub fn login_continuation(&self, return_to: Option<&str>) -> String {
        let inner = &self.inner;
        login_continuation(
            return_to,
            &LoginContinuationOptions {
                authorize_endpoint: inner.client.authorization_endpoint(),
                login_path: inner.paths.login.clone(),
                default_return_to: inner.default_return_to.clone(),
                max_return_to_length: inner.max_return_to_length,
            },
        )
    }

    /// The login endpoint: redirects to the authorization server and binds
    /// the `state` it minted to this browser.
    ///
    /// The authorize request carries every pinned extra parameter, plus
    /// each forwarded one this request's query supplies; nothing else from
    /// the query reaches it.
    ///
    /// # Errors
    ///
    /// `server_error` when the authorize URL cannot be built because of the
    /// authorization server (a failed discovery, for one), keeping the
    /// client's error only as the unexposed source; the client's own error
    /// for a local mistake; or the storage's when the pending request cannot
    /// be stored.
    pub async fn handle_login(&self, request: &Request) -> Result<Response, OAuth2Error> {
        let inner = &self.inner;
        let parts = parts_of(request);
        let jar = Arc::new(CookieJar::from_headers(&parts.headers));
        let url = request_url(&parts);
        let requested = query_first(&url, "return_to");
        let return_to = inner.safe_return_to(requested.as_deref());
        let origin = inner.origin_override(&parts);
        let mut options = LoginOptions::new().with_return_to(return_to);
        let mut scope = inner.scope.clone();
        for (name, value) in inner.authorize_params_for(&url) {
            let folded = name.to_ascii_lowercase();
            if folded == "scope" {
                scope = Some(value).filter(|value| !value.is_empty()).or(scope);
            } else if folded == "prompt" {
                options = options.with_prompt(value);
            } else {
                options = options.with_extra_param(name, value);
            }
        }
        if let Some(scope) = scope {
            options = options.with_scope(scope);
        }
        if let Some(origin) = &origin {
            options = options.with_origin(origin.clone());
        }
        if let Some(redirect_uri) = inner.derived_redirect_uri(&url, origin.as_deref()) {
            options = options.with_redirect_uri(redirect_uri);
        }
        let recording = Recording {
            storage: inner.auth_requests.for_request(&jar),
            max_age: RecordedMaxAge::requested(inner.extra.max_age),
            scope_forwarded: inner.extra.scope_forwarded,
            replaces_session: inner.session_to_replace(&jar).await,
        };
        let redirect = inner
            .client
            .login(options.with_auth_request_storage(Arc::new(recording)))
            .await
            .map_err(|error| {
                if error.is_upstream() {
                    OAuth2Error::unexpected(error)
                } else {
                    error
                }
            })?;
        let mut login_state = inner.login_state(&jar);
        login_state.hashes.push(sha256_hash(&redirect.state));
        inner.write_login_state(&jar, &login_state);
        Ok(finish(&jar, no_store(redirect_to(&redirect.url))))
    }

    /// The callback endpoint: checks the response's `iss`, requires the
    /// login-state cookie to vouch for `state`, exchanges the code, opens
    /// the session and redirects to the `return_to` recorded at login. A
    /// failure answers through the configured
    /// [`OnCallbackError`](super::OnCallbackError), else `400` JSON.
    pub async fn handle_callback(&self, request: &Request) -> Response {
        let inner = &self.inner;
        let parts = parts_of(request);
        let jar = Arc::new(CookieJar::from_headers(&parts.headers));
        let url = request_url(&parts);
        let error = match inner.issuer_refusal(&parts, &url).await {
            Some(refusal) => refusal,
            None => match self.complete_callback(&parts, &jar, &url).await {
                Ok(target) => return finish(&jar, no_store(redirect_to(&target))),
                Err(error) => error,
            },
        };
        let response = match &inner.on_callback_error {
            Some(hook) => hook.on_callback_error(&parts, error).await,
            None => json_response(
                StatusCode::BAD_REQUEST,
                &json!({
                    "error": error.error,
                    "error_description": error.error_description,
                }),
            ),
        };
        finish(&jar, no_store(response))
    }

    async fn complete_callback(
        &self,
        parts: &Parts,
        jar: &Arc<CookieJar>,
        url: &Url,
    ) -> Result<String, BffCallbackError> {
        let inner = &self.inner;
        if let Some(error) = query_first(url, "error").filter(|error| !error.is_empty()) {
            let code = if AUTHORIZATION_RESPONSE_ERRORS.contains(&error.as_str()) {
                error.as_str()
            } else {
                "invalid_request"
            };
            return Err(refusal(code, AUTHORIZATION_REFUSED));
        }
        let code = query_first(url, "code").filter(|code| !code.is_empty());
        let state = query_first(url, "state").filter(|state| !state.is_empty());
        let (Some(code), Some(state)) = (code, state) else {
            return Err(refusal("invalid_request", "missing code/state"));
        };
        let login_state = inner.login_state(jar);
        let hash = sha256_hash(&state);
        let mut matched = None;
        for (index, candidate) in login_state.hashes.iter().enumerate() {
            if timing_safe_equal_string(candidate, &hash) && matched.is_none() {
                matched = Some(index);
            }
        }
        let Some(matched) = matched else {
            return Err(refusal(
                "invalid_request",
                "state was not started in this browser",
            ));
        };
        let still_pending: Vec<String> = login_state
            .hashes
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != matched)
            .map(|(_, hash)| hash.clone())
            .collect();
        let mut recorded_session = login_state.session.clone();
        let outcome = self
            .sign_in(
                parts,
                jar,
                &code,
                &state,
                &login_state,
                &mut recorded_session,
            )
            .await;
        inner.write_login_state(
            jar,
            &LoginState {
                hashes: still_pending,
                session: recorded_session,
            },
        );
        match outcome {
            Ok(return_to) => Ok(inner.safe_return_to(return_to.as_deref()).to_owned()),
            Err(CallbackFailure::Refusal(refusal)) => Err(refusal),
            Err(CallbackFailure::TooLarge(too_large)) => Err(BffCallbackError {
                error: "server_error".to_owned(),
                error_description: "the session is too large to store in a cookie".to_owned(),
                cause: Some(Arc::new(too_large)),
            }),
            Err(CallbackFailure::Failed(cause)) => Err(BffCallbackError {
                error: "invalid_grant".to_owned(),
                error_description: "code exchange failed".to_owned(),
                cause: Some(Arc::new(cause)),
            }),
        }
    }

    async fn sign_in(
        &self,
        parts: &Parts,
        jar: &Arc<CookieJar>,
        code: &str,
        state: &str,
        login_state: &LoginState,
        recorded_session: &mut Option<SecretString>,
    ) -> Result<Option<String>, CallbackFailure> {
        let inner = &self.inner;
        let url = request_url(parts);
        let origin = inner.origin_override(parts);
        let mut options =
            ExchangeOptions::new().with_auth_request_storage(inner.auth_requests.for_request(jar));
        if let Some(origin) = &origin {
            options = options.with_origin(origin.clone());
        }
        if let Some(redirect_uri) = inner.derived_redirect_uri(&url, origin.as_deref()) {
            options = options.with_redirect_uri(redirect_uri);
        }
        let exchanged = inner
            .client
            .exchange_authorization_code(code, state, &options)
            .await?;
        let id_token = exchanged
            .raw
            .get("id_token")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let (max_age, scope_forwarded) = match exchanged.max_age {
            RecordedMaxAge::NotRecorded => (inner.extra.max_age, inner.extra.scope_forwarded),
            RecordedMaxAge::NotRequested => (None, exchanged.scope_forwarded != Some(false)),
            RecordedMaxAge::Seconds(seconds) => {
                (Some(seconds), exchanged.scope_forwarded != Some(false))
            }
        };
        if let Some(max_age) = max_age
            && (id_token.is_some() || scope_forwarded)
        {
            let claims = id_token
                .as_deref()
                .and_then(|token| inner.client.decode_id_token(token).ok());
            if let Some(shortfall) =
                auth_time_shortfall(claims.as_ref(), max_age, inner.clock.now())
            {
                return Err(CallbackFailure::Refusal(refusal(
                    "login_required",
                    shortfall,
                )));
            }
        }
        let mut user = None;
        let mut sid = None;
        let mut sub = None;
        let mut iss = None;
        if let Some(token) = &id_token
            && let Ok(claims) = inner.client.decode_id_token(token)
        {
            sid = claims
                .get("sid")
                .and_then(Value::as_str)
                .map(SecretString::from);
            sub = claims.get("sub").and_then(Value::as_str).map(str::to_owned);
            iss = claims.get("iss").and_then(Value::as_str).map(str::to_owned);
            user = Some(claims);
        }
        if let Some(resolve) = &inner.resolve_user {
            user = resolve
                .resolve_user(&exchanged.tokens, user)
                .await
                .map_err(OAuth2Error::from)?;
        }
        let now = inner.clock.now();
        let mut data = SessionData::new(exchanged.tokens.clone(), now);
        data.refresh_token = exchanged.refresh_token.clone();
        data.user = user;
        data.sid = sid;
        data.sub = sub;
        data.iss = iss;
        let inbound = jar
            .get(&inner.cookie_name)
            .filter(|value| !value.is_empty());
        let existing = match inner.session_mode {
            SessionMode::Shared => inbound.clone(),
            SessionMode::Own => None,
        };
        if existing.is_none() {
            let mut replaced: Vec<String> = Vec::new();
            for candidate in [
                inbound.clone(),
                exchanged
                    .replaces_session
                    .as_ref()
                    .map(|value| value.expose_secret().to_owned()),
                match inner.session_mode {
                    SessionMode::Own => login_state
                        .session
                        .as_ref()
                        .map(|sid| sid.expose_secret().to_owned()),
                    SessionMode::Shared => None,
                },
            ]
            .into_iter()
            .flatten()
            {
                if !candidate.is_empty() && !replaced.contains(&candidate) {
                    replaced.push(candidate);
                }
            }
            for cookie_value in &replaced {
                inner.destroy_session(cookie_value).await?;
            }
            *recorded_session = None;
        }
        let cookie_value = match &existing {
            Some(existing) => inner
                .store
                .update(existing, data)
                .await
                .map_err(OAuth2Error::from)?,
            None => inner.store.create(data).await.map_err(OAuth2Error::from)?,
        };
        if existing.as_deref() != Some(cookie_value.as_str()) {
            if let Some(too_large) = inner.session_cookie_too_large(&cookie_value) {
                if existing.is_none() {
                    inner.destroy_session(&cookie_value).await?;
                }
                return Err(CallbackFailure::TooLarge(too_large));
            }
            inner.set_session_cookie(jar, &cookie_value);
        }
        if existing.is_none() && inner.records_session_for_pending_sign_ins(&cookie_value) {
            *recorded_session = Some(cookie_value.into());
        }
        Ok(exchanged.return_to)
    }

    /// The logout endpoint: revokes the session's refresh token (best
    /// effort), destroys the session, clears the cookie, and redirects to
    /// `return_to`, or to the authorization server's end-session endpoint
    /// with RP-initiated logout. A `GET` answers `302 Found`; any other
    /// method answers `303 See Other`, so the browser follows with a `GET`.
    ///
    /// # Errors
    ///
    /// The store's error when the session cannot be read or destroyed.
    pub async fn handle_logout(&self, request: &Request) -> Result<Response, OAuth2Error> {
        let inner = &self.inner;
        let parts = parts_of(request);
        let jar = Arc::new(CookieJar::from_headers(&parts.headers));
        let url = request_url(&parts);
        let cookie_value = jar
            .get(&inner.cookie_name)
            .filter(|value| !value.is_empty());
        if cookie_value.is_some() && inner.csrf.is_some() {
            let ok = if parts.method == Method::GET {
                inner.same_origin_ok(&parts, &url)
            } else {
                inner.csrf_header_ok(&parts)
            };
            if !ok {
                let header = if parts.method == Method::GET {
                    None
                } else {
                    self.csrf_header_name()
                };
                return Ok(finish(&jar, no_store(csrf_reject(header))));
            }
        }
        let mut id_token = None;
        if let Some(cookie_value) = &cookie_value {
            let data = inner.store.read(cookie_value).await?;
            id_token = data
                .as_ref()
                .and_then(|data| data.tokens.id_token.as_ref())
                .map(|token| token.expose_secret().to_owned());
            if let Some(refresh_token) = data.as_ref().and_then(|data| data.refresh_token.as_ref())
            {
                let _ = inner
                    .client
                    .revoke(refresh_token.expose_secret(), Some("refresh_token"))
                    .await;
            }
            inner.destroy_session(cookie_value).await?;
            inner.delete_session_cookie(&jar);
        }
        let requested = query_first(&url, "return_to");
        let return_to = inner.safe_return_to(requested.as_deref());
        let status = if parts.method == Method::GET {
            StatusCode::FOUND
        } else {
            StatusCode::SEE_OTHER
        };
        if inner.rp_initiated_logout {
            if let Some(end_session) = inner.client.end_session_endpoint() {
                let origin = inner.app_origin(&parts, &url);
                if let Some(target) = end_session_url(
                    &end_session,
                    &origin,
                    id_token.as_deref(),
                    inner.client.client_id(),
                    return_to,
                ) {
                    return Ok(finish(&jar, no_store(redirect_with(&target, status))));
                }
            }
            inner.warn_logout_is_local_only();
        }
        Ok(finish(&jar, no_store(redirect_with(return_to, status))))
    }

    /// The session probe: `{ isAuthenticated, user }`, plus
    /// `sessionExpiresIn` and `logoutUrl` when signed in. Never tokens.
    ///
    /// # Errors
    ///
    /// The store's error when the session cannot be read.
    pub async fn handle_session(&self, request: &Request) -> Result<Response, OAuth2Error> {
        let inner = &self.inner;
        let parts = parts_of(request);
        let jar = Arc::new(CookieJar::from_headers(&parts.headers));
        let signed_out = json!({ "isAuthenticated": false, "user": null });
        let Some(cookie_value) = jar
            .get(&inner.cookie_name)
            .filter(|value| !value.is_empty())
        else {
            return Ok(finish(
                &jar,
                no_store(json_response(StatusCode::OK, &signed_out)),
            ));
        };
        if inner.csrf.is_some() && !inner.csrf_header_ok(&parts) {
            return Ok(finish(&jar, no_store(csrf_reject(self.csrf_header_name()))));
        }
        let body = match inner.read_live_session(&jar, &cookie_value).await? {
            None => signed_out,
            Some(data) => {
                let state = inner.signed_in_state(&data);
                json!({
                    "isAuthenticated": true,
                    "user": state.user,
                    "sessionExpiresIn": state.session_expires_in,
                    "logoutUrl": state.logout_url,
                })
            }
        };
        Ok(finish(&jar, no_store(json_response(StatusCode::OK, &body))))
    }

    /// Reads the session as the probe would, for an app rendering pages on
    /// the server.
    ///
    /// # Errors
    ///
    /// The store's error when the session cannot be read.
    pub async fn read_session(&self, request: &Request) -> Result<SessionRead, OAuth2Error> {
        let inner = &self.inner;
        let jar = Arc::new(CookieJar::from_headers(request.headers()));
        let data = match jar.get(&inner.cookie_name) {
            Some(cookie_value) => inner.read_live_session(&jar, &cookie_value).await?,
            None => None,
        };
        Ok(SessionRead {
            state: data.map_or_else(SessionState::signed_out, |data| {
                inner.signed_in_state(&data)
            }),
            set_cookies: jar.set_cookie_headers(),
        })
    }

    /// The OIDC back-channel logout receiver: verifies the form's
    /// `logout_token` and destroys the sessions it names; `400` for a
    /// missing, oversized or refused one. Mount it only when
    /// [`Bff::has_backchannel_logout`].
    ///
    /// # Errors
    ///
    /// The store's error when the sessions cannot be destroyed.
    pub async fn handle_backchannel(&self, request: &Request) -> Result<Response, OAuth2Error> {
        let inner = &self.inner;
        let bad = |description: &str| {
            no_store(json_response(
                StatusCode::BAD_REQUEST,
                &json!({ "error": "invalid_request", "error_description": description }),
            ))
        };
        let Some(options) = &inner.backchannel else {
            return Ok(no_store(json_response(
                StatusCode::BAD_REQUEST,
                &json!({ "error": "not_supported" }),
            )));
        };
        let declared = request
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim().parse::<u64>().ok());
        let declared_over = declared.is_some_and(|length| {
            usize::try_from(length).map_or(true, |length| length > options.max_body_bytes)
        });
        if request.body().len() > options.max_body_bytes || declared_over {
            return Ok(bad("request body is too large"));
        }
        let is_form = request
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .is_some_and(|essence| {
                essence
                    .trim()
                    .eq_ignore_ascii_case("application/x-www-form-urlencoded")
            });
        let logout_token = is_form
            .then(|| {
                url::form_urlencoded::parse(request.body())
                    .find(|(name, _)| name == "logout_token")
                    .map(|(_, value)| value.into_owned())
            })
            .flatten()
            .filter(|token| !token.is_empty());
        let Some(logout_token) = logout_token else {
            return Ok(bad("missing logout_token"));
        };
        let subject = match &options.verifier {
            Some(verifier) => verifier
                .verify_logout_token(&logout_token)
                .await
                .ok()
                .flatten(),
            None => inner.client.verify_logout_token(&logout_token).await.ok(),
        }
        .filter(|subject| {
            (subject.sub.is_some() || subject.sid.is_some())
                && subject.sid.as_ref().is_none_or(|sid| {
                    !sid.is_empty() && !crate::secret::is_secret_placeholder(sid.expose_secret())
                })
        });
        let Some(subject) = subject else {
            return Ok(bad("invalid logout_token"));
        };
        let Some(store) = inner.store.backchannel_logout() else {
            return Ok(no_store(json_response(
                StatusCode::BAD_REQUEST,
                &json!({ "error": "not_supported" }),
            )));
        };
        if let Some(replay) = &options.replay_store {
            match logout_token_replay_key(&logout_token) {
                Some((key, expires_at)) => {
                    if !replay.spend(&key, expires_at).await? {
                        return Ok(bad("logout_token already used"));
                    }
                }
                None => return Ok(bad("invalid logout_token")),
            }
        }
        store
            .destroy_by_logout(&LogoutCriteria {
                sub: subject.sub,
                sid: subject.sid,
            })
            .await?;
        let mut response = Response::new(Bytes::new());
        response
            .headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        Ok(response)
    }

    /// Attaches the session's access token to `request` as `Authorization:
    /// Bearer`, refreshing it first when it is within the refresh skew of
    /// expiry, so a co-located resource server validates it as usual. A
    /// request that already carries a bearer token passes untouched.
    ///
    /// A request that [`check_request_authority`] refuses is answered with
    /// its error first, whatever credentials it carries.
    ///
    /// # Errors
    ///
    /// The store's error when the session cannot be read.
    pub async fn attach_token(&self, request: &mut Parts) -> Result<AttachToken, OAuth2Error> {
        let inner = &self.inner;
        if let Err(error) = check_request_authority(request) {
            return Ok(AttachToken::Respond(error_response(&error)));
        }
        if has_bearer(request) {
            return Ok(AttachToken::Continue {
                set_cookies: Vec::new(),
            });
        }
        let jar = Arc::new(CookieJar::from_headers(&request.headers));
        if inner.csrf.is_some()
            && jar.get(&inner.cookie_name).is_some()
            && !inner.csrf_header_ok(request)
        {
            return Ok(AttachToken::Respond(finish(
                &jar,
                csrf_reject(self.csrf_header_name()),
            )));
        }
        let origin = self.inner.origin_override(request);
        match self.resolve_session_entry(&jar, origin).await? {
            Err(too_large) => Ok(AttachToken::Respond(finish(
                &jar,
                error_json(&OAuth2Error::new(ErrorCode::Server, too_large.to_string())),
            ))),
            Ok(Resolution::Unavailable) => Ok(AttachToken::Respond(finish(
                &jar,
                temporarily_unavailable(),
            ))),
            Ok(Resolution::Anonymous) => Ok(AttachToken::Continue {
                set_cookies: jar.set_cookie_headers(),
            }),
            Ok(Resolution::Active(entry)) => {
                let bearer = format!("Bearer {}", entry.data.tokens.access_token.expose_secret());
                let mut value = HeaderValue::from_str(&bearer).map_err(OAuth2Error::unexpected)?;
                value.set_sensitive(true);
                request.headers.insert(AUTHORIZATION, value);
                Ok(AttachToken::Continue {
                    set_cookies: jar.set_cookie_headers(),
                })
            }
        }
    }

    async fn resolve_session_entry(
        &self,
        jar: &CookieJar,
        origin: Option<String>,
    ) -> Result<Result<Resolution, SessionCookieTooLarge>, OAuth2Error> {
        let inner = &self.inner;
        let Some(cookie_value) = jar.get(&inner.cookie_name) else {
            return Ok(Ok(Resolution::Anonymous));
        };
        let Some(data) = inner.read_live_session(jar, &cookie_value).await? else {
            return Ok(Ok(Resolution::Anonymous));
        };
        let needs_refresh = data
            .tokens
            .access_token_expires_at
            .is_some_and(|expires_at| {
                expires_at
                    .checked_sub(inner.refresh_skew)
                    .is_none_or(|due| due < inner.clock.now())
            });
        let cookie_value = SecretString::from(cookie_value);
        if !needs_refresh || data.refresh_token.is_none() {
            return Ok(Ok(Resolution::Active(Box::new(SessionEntry {
                cookie_value,
                data,
            }))));
        }
        let entry = SessionEntry { cookie_value, data };
        Ok(self
            .refresh_session_entry(jar, entry, origin)
            .await
            .map(|outcome| match outcome {
                RefreshOutcome::Refreshed(entry) => Resolution::Active(entry),
                RefreshOutcome::Unavailable => Resolution::Unavailable,
                RefreshOutcome::Revoked => Resolution::Anonymous,
            }))
    }

    async fn refresh_session_entry(
        &self,
        jar: &CookieJar,
        entry: SessionEntry,
        origin: Option<String>,
    ) -> Result<RefreshOutcome, SessionCookieTooLarge> {
        let inner = &self.inner;
        let previous = entry.cookie_value.clone();
        let outcome = self.shared_refresh(entry, origin).await;
        match &outcome {
            RefreshOutcome::Refreshed(refreshed) if refreshed.cookie_value != previous => {
                if let Some(too_large) =
                    inner.session_cookie_too_large(refreshed.cookie_value.expose_secret())
                {
                    inner.delete_session_cookie(jar);
                    return Err(too_large);
                }
                inner.set_session_cookie(jar, refreshed.cookie_value.expose_secret());
                inner.follow_recorded_session(
                    jar,
                    previous.expose_secret(),
                    refreshed.cookie_value.expose_secret(),
                );
            }
            RefreshOutcome::Revoked => inner.delete_session_cookie(jar),
            _ => {}
        }
        Ok(outcome)
    }

    async fn shared_refresh(&self, entry: SessionEntry, origin: Option<String>) -> RefreshOutcome {
        let key = entry.cookie_value.expose_secret().to_owned();
        let (shared, task) = {
            let mut refreshes = self.inner.refreshes();
            if let Some(in_flight) = refreshes.get(&key) {
                (in_flight.clone(), None)
            } else {
                let (sender, receiver) = oneshot::channel();
                let shared = receiver
                    .map(|outcome| outcome.unwrap_or(RefreshOutcome::Unavailable))
                    .boxed()
                    .shared();
                refreshes.insert(key.clone(), shared.clone());
                let inner = self.inner.clone();
                let mine = shared.clone();
                let task: BoxFuture<'static, ()> = Box::pin(async move {
                    let slot = RefreshSlot {
                        inner: inner.clone(),
                        key,
                        mine,
                    };
                    let outcome = refresh_unless_replaced(&inner, entry, origin).await;
                    drop(slot);
                    let _ = sender.send(outcome);
                });
                (shared, Some(task))
            }
        };
        if let Some(task) = task {
            (self.inner.spawn)(task);
        }
        shared.await
    }
}

/// Leaves the in-flight map when the refresh ends, or when its task
/// unwinds or is dropped, so a later request refreshes again instead of
/// awaiting a refresh that will never finish.
struct RefreshSlot {
    inner: Arc<Inner>,
    key: String,
    mine: Shared<BoxFuture<'static, RefreshOutcome>>,
}

impl Drop for RefreshSlot {
    fn drop(&mut self) {
        let mut refreshes = self.inner.refreshes();
        if refreshes
            .get(&self.key)
            .is_some_and(|current| current.ptr_eq(&self.mine))
        {
            refreshes.remove(&self.key);
        }
    }
}

/// Ends a rotated-cookie memo entry with no successor unless
/// [`PendingRotation::finish`] ran, so an unwound refresh leaves nothing
/// pending.
struct PendingRotation<'a> {
    memo: &'a RotatedCookies,
    pending: Option<Arc<Pending>>,
}

impl PendingRotation<'_> {
    fn finish(mut self, successor: Option<&str>) {
        if let Some(pending) = self.pending.take() {
            self.memo.finish(&pending, successor);
        }
    }
}

impl Drop for PendingRotation<'_> {
    fn drop(&mut self) {
        if let Some(pending) = self.pending.take() {
            self.memo.finish(&pending, None);
        }
    }
}

async fn refresh_unless_replaced(
    inner: &Arc<Inner>,
    entry: SessionEntry,
    origin: Option<String>,
) -> RefreshOutcome {
    let Some(memo) = &inner.rotated else {
        return locked_refresh(inner, entry, origin).await;
    };
    let mut latest = entry.cookie_value.clone();
    for _ in 0..MAX_ROTATED_COOKIE_HOPS {
        match memo.successor(latest.expose_secret()) {
            Some(next) => latest = next.into(),
            None => break,
        }
    }
    if latest != entry.cookie_value {
        return match inner.store.read(latest.expose_secret()).await {
            Ok(Some(data)) => RefreshOutcome::Refreshed(Box::new(SessionEntry {
                cookie_value: latest,
                data,
            })),
            Ok(None) => RefreshOutcome::Revoked,
            Err(_) => RefreshOutcome::Unavailable,
        };
    }
    let pending = PendingRotation {
        memo,
        pending: Some(memo.start(entry.cookie_value.expose_secret())),
    };
    let previous = entry.cookie_value.clone();
    let outcome = locked_refresh(inner, entry, origin).await;
    let successor = match &outcome {
        RefreshOutcome::Refreshed(refreshed) if refreshed.cookie_value != previous => {
            Some(refreshed.cookie_value.expose_secret())
        }
        _ => None,
    };
    pending.finish(successor);
    outcome
}

async fn locked_refresh(
    inner: &Arc<Inner>,
    entry: SessionEntry,
    origin: Option<String>,
) -> RefreshOutcome {
    let Some(lock) = inner.store.refresh_lock() else {
        if !inner.warned_no_refresh_lock.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                "the BFF's session store has no refresh lock, so instances sharing it can \
                 refresh one session at once and spend its refresh token twice; implement \
                 RefreshLockStore on a shared store"
            );
        }
        return exchange_refresh(inner, entry, origin, None).await;
    };
    let task_inner = inner.clone();
    let seen = entry.data.clone();
    let cookie_value = entry.cookie_value.clone();
    let locked = with_refresh_lock(
        lock,
        entry.cookie_value.expose_secret(),
        move |lease| async move {
            let current = match task_inner.store.read(cookie_value.expose_secret()).await {
                Ok(Some(current)) => current,
                Ok(None) => return RefreshOutcome::Revoked,
                Err(_) => return RefreshOutcome::Unavailable,
            };
            if refreshed_since(&seen, &current) {
                return RefreshOutcome::Refreshed(Box::new(SessionEntry {
                    cookie_value,
                    data: current,
                }));
            }
            exchange_refresh(
                &task_inner,
                SessionEntry {
                    cookie_value,
                    data: current,
                },
                origin,
                Some(lease),
            )
            .await
        },
    )
    .await;
    locked.unwrap_or(RefreshOutcome::Unavailable)
}

fn refreshed_since(seen: &SessionData, current: &SessionData) -> bool {
    current.refresh_token != seen.refresh_token
        || current.tokens.access_token != seen.tokens.access_token
}

fn assert_same_id_token_principal(
    inner: &Inner,
    data: &SessionData,
    id_token: &str,
) -> Result<(), OAuth2Error> {
    let Some(sub) = data
        .sub
        .as_deref()
        .or_else(|| data.user.as_ref()?.get("sub")?.as_str())
    else {
        return Ok(());
    };
    let claims = inner.client.decode_id_token(id_token)?;
    let names =
        |key: &str, expected: &str| claims.get(key).and_then(Value::as_str) == Some(expected);
    if !names("sub", sub) || data.iss.as_deref().is_some_and(|iss| !names("iss", iss)) {
        return Err(OAuth2Error::new(
            ErrorCode::Server,
            "the refreshed id_token names another issuer or subject than the session's",
        ));
    }
    Ok(())
}

fn refresh_options(
    origin: Option<String>,
    id_token: Option<&SecretString>,
) -> RefreshExchangeOptions {
    let mut options = RefreshExchangeOptions::new();
    if let Some(origin) = origin {
        options = options.with_origin(origin);
    }
    if let Some(id_token) = id_token {
        options = options.with_id_token(id_token.clone());
    }
    options
}

async fn exchange_refresh(
    inner: &Arc<Inner>,
    entry: SessionEntry,
    origin: Option<String>,
    lease: Option<Arc<dyn RefreshLease>>,
) -> RefreshOutcome {
    let SessionEntry { cookie_value, data } = entry;
    let Some(refresh_token) = data.refresh_token.clone() else {
        return RefreshOutcome::Unavailable;
    };
    let attempt: Result<RefreshOutcome, OAuth2Error> = async {
        let result = inner
            .client
            .exchange_refresh_token(
                refresh_token.expose_secret(),
                &refresh_options(origin, data.tokens.id_token.as_ref()),
            )
            .await?;
        let mut tokens = result.tokens;
        if data.tokens.id_token.is_none()
            && let Some(refreshed_id_token) = &tokens.id_token
        {
            assert_same_id_token_principal(inner, &data, refreshed_id_token.expose_secret())?;
        }
        if tokens.id_token.is_none() {
            tokens.id_token = data.tokens.id_token.clone();
        }
        let mut refreshed = SessionData::new(tokens, data.created_at);
        refreshed.refresh_token = result.refresh_token.or_else(|| Some(refresh_token.clone()));
        refreshed.user = data.user.clone();
        refreshed.sid = data.sid.clone();
        let held = data
            .tokens
            .id_token
            .as_ref()
            .filter(|_| data.sub.is_none() || data.iss.is_none())
            .and_then(|token| inner.client.decode_id_token(token.expose_secret()).ok());
        let held_claim = |key: &str| {
            held.as_ref()
                .and_then(|claims| claims.get(key)?.as_str().map(str::to_owned))
        };
        refreshed.sub = data.sub.clone().or_else(|| held_claim("sub"));
        refreshed.iss = data.iss.clone().or_else(|| held_claim("iss"));
        refreshed.updated_at = inner.clock.now();
        let next = match &lease {
            Some(lease) => lease.update(refreshed.clone()).await?,
            None => {
                inner
                    .store
                    .update(cookie_value.expose_secret(), refreshed.clone())
                    .await?
            }
        };
        Ok(RefreshOutcome::Refreshed(Box::new(SessionEntry {
            cookie_value: next.into(),
            data: refreshed,
        })))
    }
    .await;
    let error = match attempt {
        Ok(outcome) => return outcome,
        Err(error) => error,
    };
    if !matches!(
        error.code(),
        ErrorCode::InvalidGrant | ErrorCode::InvalidToken
    ) {
        return RefreshOutcome::Unavailable;
    }
    let current = match inner.store.read(cookie_value.expose_secret()).await {
        Ok(current) => current,
        Err(_) => return RefreshOutcome::Unavailable,
    };
    if let Some(current) = &current
        && current.refresh_token.as_ref() != Some(&refresh_token)
    {
        return RefreshOutcome::Refreshed(Box::new(SessionEntry {
            cookie_value,
            data: current.clone(),
        }));
    }
    let Some(lease) = lease else {
        return match inner.destroy_session(cookie_value.expose_secret()).await {
            Ok(()) => RefreshOutcome::Revoked,
            Err(_) => RefreshOutcome::Unavailable,
        };
    };
    if current.is_some() {
        match lease.destroy(refresh_token.expose_secret()).await {
            Ok(true) => {}
            Ok(false) => {
                return after_refused_destroy(inner, cookie_value.expose_secret(), &refresh_token)
                    .await;
            }
            Err(_) => return RefreshOutcome::Unavailable,
        }
    }
    if let Some(memo) = &inner.rotated {
        memo.forget(cookie_value.expose_secret());
    }
    RefreshOutcome::Revoked
}

async fn after_refused_destroy(
    inner: &Arc<Inner>,
    cookie_value: &str,
    refresh_token: &SecretString,
) -> RefreshOutcome {
    match inner.store.read(cookie_value).await {
        Ok(None) => RefreshOutcome::Revoked,
        Ok(Some(current)) if current.refresh_token.as_ref() != Some(refresh_token) => {
            RefreshOutcome::Refreshed(Box::new(SessionEntry {
                cookie_value: cookie_value.into(),
                data: current,
            }))
        }
        _ => RefreshOutcome::Unavailable,
    }
}

impl Inner {
    fn refreshes(
        &self,
    ) -> MutexGuard<'_, HashMap<String, Shared<BoxFuture<'static, RefreshOutcome>>>> {
        self.refreshes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn safe_return_to<'a>(&'a self, value: Option<&'a str>) -> &'a str {
        safe_return_to(
            value,
            &self.default_return_to,
            &SafeReturnToOptions {
                max_length: self.max_return_to_length,
            },
        )
    }

    fn origin_override(&self, parts: &Parts) -> Option<String> {
        self.resolve_origin
            .as_ref()
            .and_then(|resolve| resolve(parts))
    }

    fn app_origin(&self, parts: &Parts, url: &Url) -> String {
        if let Some(origin) = self.origin_override(parts) {
            return origin;
        }
        let configured = (!self.derive_redirect_uri)
            .then(|| self.client.redirect_uri())
            .flatten()
            .and_then(|uri| Url::parse(uri).ok());
        configured
            .as_ref()
            .unwrap_or(url)
            .origin()
            .ascii_serialization()
    }

    fn derived_redirect_uri(&self, url: &Url, origin: Option<&str>) -> Option<String> {
        if !self.derive_redirect_uri {
            return None;
        }
        let base = match origin {
            Some(origin) => Url::parse(origin).ok()?,
            None => url.clone(),
        };
        base.join(&self.paths.callback).ok().map(String::from)
    }

    fn authorize_params_for(&self, url: &Url) -> Vec<(String, String)> {
        let mut entries: Vec<(String, String)> = self
            .extra
            .fixed
            .iter()
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect();
        for name in &self.extra.forwarded {
            if let Some(value) = query_first(url, name) {
                entries.push((name.clone(), value));
            }
        }
        entries
    }

    async fn issuer_refusal(&self, parts: &Parts, url: &Url) -> Option<BffCallbackError> {
        let origin = self.origin_override(parts);
        match self
            .client
            .issuer_refusal_of(url.query().unwrap_or_default(), origin.as_deref())
            .await
        {
            Ok(None) => None,
            Ok(Some(refused)) => Some(BffCallbackError {
                error: "invalid_request".to_owned(),
                error_description: refused.description().unwrap_or_default().to_owned(),
                cause: Some(Arc::new(refused)),
            }),
            Err(cause) => Some(BffCallbackError {
                error: if cause.code() == ErrorCode::TemporarilyUnavailable {
                    "temporarily_unavailable"
                } else {
                    "server_error"
                }
                .to_owned(),
                error_description: "the authorization response issuer could not be checked"
                    .to_owned(),
                cause: Some(Arc::new(cause)),
            }),
        }
    }

    async fn session_to_replace(&self, jar: &CookieJar) -> Option<SecretString> {
        if self.session_mode != SessionMode::Own || self.stateless_store {
            return None;
        }
        let inbound = jar
            .get(&self.cookie_name)
            .filter(|value| value.encode_utf16().count() <= MAX_RECORDED_SESSION_ID_LENGTH)?;
        match self.store.read(&inbound).await {
            Ok(None) => None,
            Ok(Some(_)) | Err(_) => Some(inbound.into()),
        }
    }

    async fn destroy_session(&self, cookie_value: &str) -> Result<(), OAuth2Error> {
        if let Some(memo) = &self.rotated {
            memo.forget(cookie_value);
        }
        Ok(self.store.destroy(cookie_value).await?)
    }

    fn is_beyond_session_max_age(&self, data: &SessionData) -> bool {
        if self.session_mode != SessionMode::Own || data.created_at <= SystemTime::UNIX_EPOCH {
            return false;
        }
        self.clock
            .now()
            .duration_since(data.created_at)
            .is_ok_and(|age| age > self.session_max_age)
    }

    async fn read_live_session(
        &self,
        jar: &CookieJar,
        cookie_value: &str,
    ) -> Result<Option<SessionData>, OAuth2Error> {
        let Some(data) = self.store.read(cookie_value).await? else {
            return Ok(None);
        };
        if !self.is_beyond_session_max_age(&data) {
            return Ok(Some(data));
        }
        self.destroy_session(cookie_value).await?;
        self.delete_session_cookie(jar);
        Ok(None)
    }

    fn signed_in_state(&self, data: &SessionData) -> SessionState {
        let mut state = SessionState::signed_out();
        state.is_authenticated = true;
        state.user = data.user.clone();
        state.session_expires_in = data.tokens.access_token_expires_at.map(|expires_at| {
            let millis = expires_at
                .duration_since(self.clock.now())
                .map_or(0, |left| left.as_millis());
            u64::try_from((millis + 500) / 1000).unwrap_or(u64::MAX)
        });
        state.logout_url = Some(self.paths.logout.clone());
        state
    }

    fn set_session_cookie(&self, jar: &CookieJar, cookie_value: &str) {
        jar.set(
            &self.cookie_name,
            cookie_value,
            &self.cookie,
            self.cookie_max_age,
        );
    }

    fn delete_session_cookie(&self, jar: &CookieJar) {
        jar.delete(&self.cookie_name, &self.cookie);
    }

    fn session_cookie_too_large(&self, cookie_value: &str) -> Option<SessionCookieTooLarge> {
        let size = self.cookie_name.len() + 1 + encode_uri_component(cookie_value).len();
        (size > MAX_SESSION_COOKIE_NAME_VALUE_BYTES).then_some(SessionCookieTooLarge {
            size,
            limit: MAX_SESSION_COOKIE_NAME_VALUE_BYTES,
        })
    }

    fn records_session_for_pending_sign_ins(&self, cookie_value: &str) -> bool {
        self.session_mode == SessionMode::Own
            && !self.stateless_store
            && self.cookie.same_site == SameSite::Strict
            && self.cookie_max_age.is_some()
            && cookie_value.encode_utf16().count() <= MAX_RECORDED_SESSION_ID_LENGTH
    }

    fn login_state(&self, jar: &CookieJar) -> LoginState {
        let mut state = LoginState::default();
        let Some(value) = jar.get(&self.login_state_cookie_name) else {
            return state;
        };
        for part in value.split(LOGIN_STATE_SEPARATOR) {
            if let Some(encoded) = part.strip_prefix(LOGIN_STATE_SESSION_PREFIX) {
                if let Some(session) = decode_recorded_session(encoded) {
                    state.session = Some(session.into());
                }
            } else if !part.is_empty() {
                state.hashes.push(part.to_owned());
            }
        }
        state
    }

    fn follow_recorded_session(&self, jar: &CookieJar, previous: &str, successor: &str) {
        let login_state = self.login_state(jar);
        if !login_state
            .session
            .as_ref()
            .is_some_and(|id| timing_safe_equal_string(id.expose_secret(), previous))
        {
            return;
        }
        self.write_login_state(
            jar,
            &LoginState {
                hashes: login_state.hashes,
                session: self
                    .records_session_for_pending_sign_ins(successor)
                    .then(|| successor.into()),
            },
        );
    }

    fn write_login_state(&self, jar: &CookieJar, state: &LoginState) {
        if state.hashes.is_empty() {
            jar.delete(&self.login_state_cookie_name, &self.login_state);
            return;
        }
        let skip = state.hashes.len().saturating_sub(MAX_PENDING_LOGIN_STATES);
        let mut parts: Vec<String> = state.hashes.iter().skip(skip).cloned().collect();
        if let Some(session) = &state.session {
            parts.push(format!(
                "{LOGIN_STATE_SESSION_PREFIX}{}",
                base64url_encode(session.expose_secret().as_bytes())
            ));
        }
        jar.set(
            &self.login_state_cookie_name,
            &parts.join(&LOGIN_STATE_SEPARATOR.to_string()),
            &self.login_state,
            Some(self.login_state_ttl),
        );
    }

    fn csrf_header_ok(&self, parts: &Parts) -> bool {
        let Some(csrf) = &self.csrf else {
            return true;
        };
        let value = parts
            .headers
            .get(csrf.header_name.as_str())
            .and_then(|value| value.to_str().ok());
        match &csrf.header_value {
            Some(expected) => value == Some(expected.as_str()),
            None => value.is_some_and(|value| !value.is_empty()),
        }
    }

    fn same_origin_ok(&self, parts: &Parts, url: &Url) -> bool {
        let header = |name: &str| {
            parts
                .headers
                .get(name)
                .and_then(|value| value.to_str().ok())
                .filter(|value| !value.is_empty())
        };
        if let Some(site) = header("sec-fetch-site") {
            return site == "same-origin" || site == "none";
        }
        let targets = [
            url.origin().ascii_serialization(),
            self.app_origin(parts, url),
        ];
        for name in ["origin", "referer"] {
            if let Some(value) = header(name) {
                return Url::parse(value)
                    .is_ok_and(|parsed| targets.contains(&parsed.origin().ascii_serialization()));
            }
        }
        false
    }

    fn warn_logout_is_local_only(&self) {
        if self
            .warned_logout_is_local_only
            .swap(true, Ordering::Relaxed)
        {
            return;
        }
        tracing::warn!(
            "rp_initiated_logout is on but no end_session endpoint is known, so logout \
             only clears this app's session; the identity provider's stays alive and the \
             next sign-in will be silent. Give the client an issuer so discovery can find \
             the endpoint, or set the end-session endpoint explicitly."
        );
    }
}

fn decode_recorded_session(encoded: &str) -> Option<String> {
    let bytes = base64url_decode(encoded).ok()?;
    let value = String::from_utf8(bytes).ok()?;
    (!value.is_empty() && value.encode_utf16().count() <= MAX_RECORDED_SESSION_ID_LENGTH)
        .then_some(value)
}

fn auth_time_shortfall(
    claims: Option<&UserInfoClaims>,
    max_age: u64,
    now: SystemTime,
) -> Option<&'static str> {
    let auth_time = claims
        .and_then(|claims| claims.get("auth_time"))
        .and_then(Value::as_f64)
        .filter(|value| value.is_finite());
    let Some(auth_time) = auth_time else {
        return Some(
            "the ID token has no auth_time, which the max_age this sign-in requested requires",
        );
    };
    let now_seconds = now
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0.0, |since| since.as_secs() as f64);
    let age = now_seconds - auth_time;
    if age < -(AUTH_TIME_LEEWAY_SECONDS as f64) {
        return Some("the ID token's auth_time is in the future");
    }
    // max_age=0 asks for a sign-in during this request, which lives at most
    // MAX_AGE_ZERO_WINDOW_SECONDS; an older auth_time shows the issuer reused
    // a session.
    let limit = if max_age == 0 {
        MAX_AGE_ZERO_WINDOW_SECONDS
    } else {
        max_age
    };
    if age > limit as f64 + AUTH_TIME_LEEWAY_SECONDS as f64 {
        return Some("the ID token's auth_time is older than the max_age this sign-in requested");
    }
    None
}

/// The codes an authorization response may carry (RFC 6749 §4.1.2.1, OpenID
/// Connect Core 1.0 §3.1.2.6, RFC 8707 §2); the callback answers any other
/// as `invalid_request`.
const AUTHORIZATION_RESPONSE_ERRORS: [&str; 17] = [
    "invalid_request",
    "unauthorized_client",
    "access_denied",
    "unsupported_response_type",
    "invalid_scope",
    "server_error",
    "temporarily_unavailable",
    "invalid_target",
    "interaction_required",
    "login_required",
    "account_selection_required",
    "consent_required",
    "invalid_request_uri",
    "invalid_request_object",
    "request_not_supported",
    "request_uri_not_supported",
    "registration_not_supported",
];

/// The callback's description for an error response, in place of the
/// authorization server's own text, which anyone can put in the URL.
const AUTHORIZATION_REFUSED: &str = "the authorization server refused the sign-in";

fn refusal(error: &str, description: &str) -> BffCallbackError {
    BffCallbackError {
        error: error.to_owned(),
        error_description: description.to_owned(),
        cause: None,
    }
}

fn end_session_url(
    end_session: &str,
    origin: &str,
    id_token: Option<&str>,
    client_id: &str,
    return_to: &str,
) -> Option<String> {
    let base = Url::parse(origin).ok()?;
    let mut url = base.join(end_session).ok()?;
    let post_logout = base.join(return_to).ok()?;
    {
        let existing: Vec<(String, String)> = url
            .query_pairs()
            .filter(|(name, _)| {
                !matches!(
                    name.as_ref(),
                    "id_token_hint" | "client_id" | "post_logout_redirect_uri"
                )
            })
            .map(|(name, value)| (name.into_owned(), value.into_owned()))
            .collect();
        let mut query = url.query_pairs_mut();
        query.clear();
        query.extend_pairs(existing);
        if let Some(id_token) = id_token {
            query.append_pair("id_token_hint", id_token);
        }
        query.append_pair("client_id", client_id);
        query.append_pair("post_logout_redirect_uri", post_logout.as_str());
    }
    Some(url.into())
}

/// Records the BFF's authentication controls on each pending sign-in the
/// client stores.
struct Recording {
    storage: Arc<dyn AuthRequestStorage>,
    max_age: RecordedMaxAge,
    scope_forwarded: bool,
    replaces_session: Option<SecretString>,
}

#[async_trait]
impl AuthRequestStorage for Recording {
    async fn get(&self, state: &str) -> Result<Option<AuthRequestRecord>, ServiceError> {
        self.storage.get(state).await
    }

    async fn set(&self, state: &str, mut value: AuthRequestRecord) -> Result<(), ServiceError> {
        value.max_age = self.max_age;
        value.scope_forwarded = Some(self.scope_forwarded);
        if let Some(replaces) = &self.replaces_session {
            value.replaces_session = Some(replaces.clone());
        }
        self.storage.set(state, value).await
    }

    async fn take(&self, state: &str) -> Result<Option<AuthRequestRecord>, ServiceError> {
        self.storage.take(state).await
    }

    async fn delete(&self, state: &str) -> Result<(), ServiceError> {
        self.storage.delete(state).await
    }

    async fn clear(&self) -> Result<(), ServiceError> {
        self.storage.clear().await
    }
}

fn parts_of(request: &Request) -> Parts {
    let mut parts = request.clone().into_parts().0;
    parts.extensions.clear();
    parts
}

/// The URL the browser reached: the request's absolute URI, else its
/// `Host` header over `http`, as Hono reports a plain-HTTP request.
fn request_url(parts: &Parts) -> Url {
    if parts.uri.scheme().is_some()
        && let Ok(url) = Url::parse(&parts.uri.to_string())
    {
        return url;
    }
    let host = parts
        .headers
        .get(HOST)
        .and_then(|value| value.to_str().ok())
        .or_else(|| parts.uri.authority().map(|authority| authority.as_str()))
        .unwrap_or("localhost");
    let path = parts.uri.path_and_query().map_or("/", |path| path.as_str());
    Url::parse(&format!("http://{host}{path}")).unwrap_or_else(|_| unreachable_url())
}

#[allow(clippy::unwrap_used, reason = "a literal URL that always parses")]
fn unreachable_url() -> Url {
    Url::parse("http://localhost/").unwrap()
}

fn query_first(url: &Url, name: &str) -> Option<String> {
    url.query_pairs()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

fn has_bearer(parts: &Parts) -> bool {
    parts
        .headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(|c: char| c.is_ascii_whitespace()))
        .is_some_and(|(scheme, rest)| {
            scheme.eq_ignore_ascii_case("bearer") && !rest.trim_start().is_empty()
        })
}

fn json_response(status: StatusCode, body: &Value) -> Response {
    let mut response = Response::new(Bytes::from(body.to_string()));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}

fn redirect_to(location: &str) -> Response {
    redirect_with(location, StatusCode::FOUND)
}

fn redirect_with(location: &str, status: StatusCode) -> Response {
    let mut response = Response::new(Bytes::new());
    *response.status_mut() = status;
    if let Ok(value) = HeaderValue::from_str(location) {
        response.headers_mut().insert(LOCATION, value);
    }
    response
}

fn no_store(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(VARY, HeaderValue::from_static("Cookie"));
    response
}

fn finish(jar: &CookieJar, mut response: Response) -> Response {
    for cookie in jar.set_cookie_headers() {
        response.headers_mut().append(SET_COOKIE, cookie);
    }
    response
}

fn csrf_reject(header: Option<&str>) -> Response {
    let description = match header {
        Some(name) => format!(
            "Send the {name} header. See https://www.udibo.com/docs/oauth2/rust/guides/add-sign-in"
        ),
        None => "Missing or invalid CSRF header on a credentialed request.".to_owned(),
    };
    json_response(
        StatusCode::FORBIDDEN,
        &json!({
            "error": "csrf_validation_failed",
            "error_description": description,
        }),
    )
}

fn error_json(error: &OAuth2Error) -> Response {
    let mut response = json_response(
        error.status(),
        &json!({
            "error": error.code().as_str(),
            "error_description": error.exposed_description(),
        }),
    );
    if error.status() == StatusCode::UNAUTHORIZED
        && let Ok(value) =
            HeaderValue::from_str(&format!("Bearer error=\"{}\"", error.code().as_str()))
    {
        response.headers_mut().insert(WWW_AUTHENTICATE, value);
    }
    response
}

fn temporarily_unavailable() -> Response {
    error_json(
        &OAuth2Error::new(
            ErrorCode::TemporarilyUnavailable,
            "token refresh temporarily unavailable",
        )
        .with_status(StatusCode::BAD_GATEWAY)
        .with_exposed_description("token refresh temporarily unavailable"),
    )
}

/// The replay key (`logout-token:<jti>`) and replay deadline (expiry plus clock tolerance) of a verified
/// logout token, or `None` when it has no non-empty `jti` or finite `exp`.
fn logout_token_replay_key(token: &str) -> Option<(String, std::time::SystemTime)> {
    let payload = token.split('.').nth(1)?;
    let bytes = crate::crypto::base64url_decode(payload).ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let jti = claims.get("jti")?.as_str().filter(|jti| !jti.is_empty())?;
    let exp = claims.get("exp")?.as_f64().filter(|exp| exp.is_finite())?;
    let expires_at = if exp <= 0.0 {
        std::time::UNIX_EPOCH
    } else {
        std::time::UNIX_EPOCH
            .checked_add(std::time::Duration::try_from_secs_f64(exp.ceil()).ok()?)?
    };
    let deadline = expires_at.checked_add(crate::client::ID_TOKEN_CLOCK_TOLERANCE)?;
    Some((format!("logout-token:{jti}"), deadline))
}
