use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures_util::future::BoxFuture;

use super::cookies::{CookieConfigError, CookieOptions};
use crate::client::{TokenBundle, UserInfoClaims};
use crate::dpop::DpopReplayStore;
use crate::error::ServiceError;

/// Runs a future to completion on the application's runtime, detached from
/// the request that started it; `tokio::spawn` in an axum app.
///
/// The BFF runs each token refresh this way, from the token request until
/// the new tokens are stored, so a browser that drops the request mid-way
/// cannot leave the session holding a refresh token the authorization
/// server has already rotated out.
pub type Spawn = Arc<dyn Fn(BoxFuture<'static, ()>) + Send + Sync>;

/// Settings for the BFF session cookie. Defaults follow the IETF "OAuth 2.0
/// for Browser-Based Apps" BCP: `Secure`, `HttpOnly`, `SameSite=Lax`,
/// `Path=/`, no `Domain`, and the `__Host-` prefix when the other
/// attributes allow it (`__Host-oauth2_session`, else `oauth2_session`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct BffCookieOptions {
    /// Name, path, `Secure`, `SameSite` and domain. The login-state cookie
    /// inherits `secure`, `path` and `domain`.
    ///
    /// `SameSite` defaults to `Lax`, so the browser sends the new session
    /// cookie on the redirect that follows the callback from a cross-site
    /// authorization server; with `Strict` it does not, and the sign-in
    /// loops. Cross-site requests other than top-level `GET` navigations
    /// still carry no cookie, and CSRF protection is on by default. `Strict`
    /// suits an authorization server on the same site, or a callback that
    /// lands on a page of the app's own before it needs the session.
    pub cookie: CookieOptions,
    /// Whether the cookie is `HttpOnly`; on when `None`.
    pub http_only: Option<bool>,
    /// The cookie's `Max-Age`. In [`SessionMode::Own`] it defaults to the
    /// session's maximum age and may not be shorter; in
    /// [`SessionMode::Shared`] it has no default.
    pub max_age: Option<CookieMaxAge>,
}

impl BffCookieOptions {
    /// Set [`cookie`](Self::cookie), preserving the other options.
    #[must_use]
    pub fn with_cookie(mut self, value: CookieOptions) -> Self {
        self.cookie = value;
        self
    }

    /// Set [`http_only`](Self::http_only), preserving the other options.
    #[must_use]
    pub fn with_http_only(mut self, value: Option<bool>) -> Self {
        self.http_only = value;
        self
    }

    /// Set [`max_age`](Self::max_age), preserving the other options.
    #[must_use]
    pub fn with_max_age(mut self, value: Option<CookieMaxAge>) -> Self {
        self.max_age = value;
        self
    }
}

/// A cookie's lifetime.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CookieMaxAge {
    /// No `Max-Age`: the browser drops the cookie when it closes. The
    /// session's own maximum age still applies.
    Session,
    /// This `Max-Age`, rounded up to whole seconds; at most 400 days.
    Duration(Duration),
}

/// Who owns the session record the BFF writes at the callback.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SessionMode {
    /// The BFF creates its own session at each sign-in, with a fresh id,
    /// and destroys the session the browser held before.
    #[default]
    Own,
    /// The app created the session at its own login step; the BFF attaches
    /// tokens to it with `update`, and creates one only when the browser
    /// has no session cookie. Name the app's cookie in
    /// [`BffCookieOptions`].
    ///
    /// **Session fixation is the app's to prevent in this mode.** The BFF
    /// keeps the inbound session id, because the record and every other
    /// reference to its id belong to the app. A store for this mode should
    /// return a new cookie value from the `update` that signs a user in (the
    /// BFF then sets it), unless the app's login step already minted a fresh
    /// session id on success. Otherwise a cookie an attacker planted before
    /// sign-in will carry the signed-in session.
    Shared,
}

/// CSRF defense for the credentialed surface: a request carrying the
/// session cookie must also carry a custom header, which a cross-site page
/// cannot send without a CORS preflight. `GET` logout, a navigation that
/// cannot carry one, is guarded by a same-origin check that fails closed.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct CsrfOptions {
    /// Whether the check runs; turn it off only when something in front of
    /// the BFF already stops cross-site requests.
    pub enabled: bool,
    /// The header required; `x-csrf` by default, matched case-insensitively.
    pub header_name: String,
    /// The value it must hold; any non-empty value when `None`.
    pub header_value: Option<String>,
}

impl CsrfOptions {
    /// Set [`enabled`](Self::enabled), preserving the other options.
    #[must_use]
    pub fn with_enabled(mut self, value: bool) -> Self {
        self.enabled = value;
        self
    }

    /// Set [`header_name`](Self::header_name), preserving the other options.
    #[must_use]
    pub fn with_header_name(mut self, value: String) -> Self {
        self.header_name = value;
        self
    }

    /// Set [`header_value`](Self::header_value), preserving the other options.
    #[must_use]
    pub fn with_header_value(mut self, value: Option<String>) -> Self {
        self.header_value = value;
        self
    }
}

impl Default for CsrfOptions {
    fn default() -> Self {
        Self {
            enabled: true,
            header_name: "x-csrf".to_owned(),
            header_value: None,
        }
    }
}

impl CsrfOptions {
    /// The check turned off.
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            ..Self::default()
        }
    }
}

/// Paths of the session endpoints, as the browser reaches them.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct BffPaths {
    /// The base an adapter mounts the routes under; `/auth` by default, and
    /// `""` mounts the paths verbatim. Every mounted path must sit under it.
    pub base_path: String,
    /// Starts sign-in; `/auth/login`.
    pub login: String,
    /// The redirect target the authorization server returns to;
    /// `/auth/callback`.
    pub callback: String,
    /// Ends the session; `/auth/logout`.
    pub logout: String,
    /// The session probe; `/auth/session`.
    pub session: String,
    /// The back-channel logout receiver; `/auth/backchannel`.
    pub backchannel: String,
}

impl BffPaths {
    /// Set [`base_path`](Self::base_path), preserving the other options.
    #[must_use]
    pub fn with_base_path(mut self, value: String) -> Self {
        self.base_path = value;
        self
    }

    /// Set [`login`](Self::login), preserving the other options.
    #[must_use]
    pub fn with_login(mut self, value: String) -> Self {
        self.login = value;
        self
    }

    /// Set [`callback`](Self::callback), preserving the other options.
    #[must_use]
    pub fn with_callback(mut self, value: String) -> Self {
        self.callback = value;
        self
    }

    /// Set [`logout`](Self::logout), preserving the other options.
    #[must_use]
    pub fn with_logout(mut self, value: String) -> Self {
        self.logout = value;
        self
    }

    /// Set [`session`](Self::session), preserving the other options.
    #[must_use]
    pub fn with_session(mut self, value: String) -> Self {
        self.session = value;
        self
    }

    /// Set [`backchannel`](Self::backchannel), preserving the other options.
    #[must_use]
    pub fn with_backchannel(mut self, value: String) -> Self {
        self.backchannel = value;
        self
    }
}

impl Default for BffPaths {
    fn default() -> Self {
        Self {
            base_path: "/auth".to_owned(),
            login: "/auth/login".to_owned(),
            callback: "/auth/callback".to_owned(),
            logout: "/auth/logout".to_owned(),
            session: "/auth/session".to_owned(),
            backchannel: "/auth/backchannel".to_owned(),
        }
    }
}

/// The subject a verified OIDC `logout_token` says to sign out.
pub type BackchannelLogoutSubject = crate::client::LogoutTokenSubject;

/// Verifies an OIDC back-channel `logout_token`: its signature against the
/// OP's keys and its claims (`iss`, `aud`, `iat`, `exp`, the
/// `http://schemas.openid.net/event/backchannel-logout` event, `sub` or
/// `sid`, no `nonce`, and `jti` replay). Answer `Ok(None)` or an error to
/// refuse it; either way the receiver answers the same `400`, so a failing
/// verifier never signs anyone out.
#[async_trait]
pub trait LogoutTokenVerifier: Send + Sync {
    /// The subject to sign out, or `None` to refuse.
    async fn verify_logout_token(
        &self,
        logout_token: &str,
    ) -> Result<Option<BackchannelLogoutSubject>, ServiceError>;
}

/// OIDC Back-Channel Logout. Requires a session store with
/// [`SessionStore::backchannel_logout`](super::SessionStore::backchannel_logout).
///
/// [`BackchannelLogout::default`] verifies each `logout_token` with the
/// BFF's client ([`DirectClient::verify_logout_token`](crate::client::DirectClient::verify_logout_token)),
/// which does not detect replay. Set [`BackchannelLogout::replay_store`]
/// to refuse a `jti` already spent, or supply a verifier with
/// [`BackchannelLogout::new`] that does.
#[derive(Clone)]
#[non_exhaustive]
pub struct BackchannelLogout {
    /// Verifies each `logout_token`; `None` uses the BFF's client.
    pub verifier: Option<Arc<dyn LogoutTokenVerifier>>,
    /// The largest body read; 64 KiB by default. A larger one is refused
    /// with `400 invalid_request` before the verifier runs.
    pub max_body_bytes: usize,
    /// Spends each verified token's `jti` (as `logout-token:<jti>`, until its
    /// `exp` plus clock tolerance) so a replayed token is refused with `400 invalid_request`. A
    /// token without a `jti` or `exp` is refused while it is set. Share one
    /// store across instances behind a load balancer.
    pub replay_store: Option<Arc<dyn DpopReplayStore>>,
}

impl BackchannelLogout {
    /// Set [`verifier`](Self::verifier), preserving the other options.
    #[must_use]
    pub fn with_verifier(mut self, value: Option<Arc<dyn LogoutTokenVerifier>>) -> Self {
        self.verifier = value;
        self
    }

    /// Set [`max_body_bytes`](Self::max_body_bytes), preserving the other options.
    #[must_use]
    pub fn with_max_body_bytes(mut self, value: usize) -> Self {
        self.max_body_bytes = value;
        self
    }

    /// Set [`replay_store`](Self::replay_store), preserving the other options.
    #[must_use]
    pub fn with_replay_store(mut self, value: Option<Arc<dyn DpopReplayStore>>) -> Self {
        self.replay_store = value;
        self
    }
}

impl BackchannelLogout {
    /// Back-channel logout verified by `verifier`, with the default body
    /// limit.
    pub fn new(verifier: Arc<dyn LogoutTokenVerifier>) -> Self {
        Self {
            verifier: Some(verifier),
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            replay_store: None,
        }
    }
}

impl Default for BackchannelLogout {
    /// Back-channel logout verified by the BFF's client, with the default
    /// body limit.
    fn default() -> Self {
        Self {
            verifier: None,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            replay_store: None,
        }
    }
}

impl fmt::Debug for BackchannelLogout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackchannelLogout")
            .field("max_body_bytes", &self.max_body_bytes)
            .field("replay_store", &self.replay_store.is_some())
            .finish_non_exhaustive()
    }
}

/// The default body limit for the back-channel receiver: 64 KiB.
pub const DEFAULT_MAX_BODY_BYTES: usize = 65_536;

/// Enriches the session's user at the callback, after the code exchange,
/// for example from the app's database.
#[async_trait]
pub trait ResolveUser: Send + Sync {
    /// The user to store, given the tokens and the ID token's claims. Any
    /// error, an [`OAuth2Error`](crate::error::OAuth2Error) included, fails the
    /// sign-in with the fixed `invalid_grant` "code exchange failed"
    /// answer; the error is kept as the cause for logging, never shown.
    async fn resolve_user(
        &self,
        tokens: &TokenBundle,
        id_token_claims: Option<UserInfoClaims>,
    ) -> Result<Option<UserInfoClaims>, ServiceError>;
}

/// Why the callback could not complete a sign-in.
#[derive(Clone, Debug)]
pub struct BffCallbackError {
    /// An OAuth 2.0 error code: the authorization server's `error` when an
    /// authorization response may carry it (RFC 6749 §4.1.2.1, OpenID
    /// Connect Core 1.0 §3.1.2.6, RFC 8707), described only as "the
    /// authorization server refused the sign-in" since anyone can craft the
    /// callback URL, `invalid_request` (any other `error`, missing `code` or
    /// `state`, a `state` this browser
    /// never started, or a refused `iss`), `server_error` or
    /// `temporarily_unavailable` (the `iss` could not be checked, or the
    /// session is too large for a cookie), `invalid_grant` (the exchange or
    /// a later step failed), or `login_required` (`auth_time` does not meet
    /// a pinned `max_age`).
    pub error: String,
    /// A description without secrets.
    pub error_description: String,
    /// What failed, for `invalid_grant`, an `iss` problem, or a session
    /// too large for a cookie.
    pub cause: Option<Arc<dyn std::error::Error + Send + Sync>>,
}

/// Answers the callback when it fails, such as with a redirect to the
/// app's sign-in page; without it the BFF answers `400` with
/// `{ error, error_description }`.
#[async_trait]
pub trait OnCallbackError: Send + Sync {
    /// The response for `error`.
    async fn on_callback_error(
        &self,
        request: &http::request::Parts,
        error: BffCallbackError,
    ) -> crate::Response;
}

/// Resolves the origin (scheme and host) the browser reached, to build the
/// authorize URL and `redirect_uri` for it. Return only trusted origins,
/// never a raw `Host`; `None` uses the client's configured origin.
pub type ResolveOrigin = Arc<dyn Fn(&http::request::Parts) -> Option<String> + Send + Sync>;

/// How long the instance that ran a refresh answers a request still
/// carrying the cookie it replaced, with the new session instead of a
/// replayed refresh token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RotatedCookieGrace {
    /// How long a replaced cookie is honored; 10 seconds by default.
    pub ttl: Duration,
    /// How many replacements are remembered; 1000 by default.
    pub max_entries: usize,
}

impl RotatedCookieGrace {
    /// Set [`ttl`](Self::ttl), preserving the other options.
    #[must_use]
    pub fn with_ttl(mut self, value: Duration) -> Self {
        self.ttl = value;
        self
    }

    /// Set [`max_entries`](Self::max_entries), preserving the other options.
    #[must_use]
    pub fn with_max_entries(mut self, value: usize) -> Self {
        self.max_entries = value;
        self
    }
}

impl Default for RotatedCookieGrace {
    fn default() -> Self {
        Self {
            ttl: Duration::from_secs(10),
            max_entries: 1000,
        }
    }
}

/// The session cookie would be larger than every browser stores, so the
/// browser would drop it. Most often a stateless store is holding a large
/// access token, such as one signed with ML-DSA: issue the client opaque
/// access tokens, or use a stateful store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionCookieTooLarge {
    /// The size of the cookie's `name=value`, in bytes.
    pub size: usize,
    /// The most bytes allowed.
    pub limit: usize,
}

impl fmt::Display for SessionCookieTooLarge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "The session cookie would be {} bytes, over the {}-byte limit for a \
             cookie's name and value that every browser stores (RFC 6265 section \
             6.1 guarantees 4096 bytes with its attributes), so the browser would \
             drop it. The session store put the whole session in the cookie. Most \
             often the access token is too large, such as one signed with ML-DSA: \
             issue this client opaque access tokens, or use a stateful SessionStore \
             that keeps tokens on the server and puts only a session id in the \
             cookie.",
            self.size, self.limit
        )
    }
}

impl std::error::Error for SessionCookieTooLarge {}

/// A BFF configuration [`BffBuilder::build`](super::BffBuilder::build)
/// refused.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BffConfigError {
    /// No [`Spawn`] was given.
    MissingSpawn,
    /// The client sends DPoP proofs; the BFF sends its tokens as bearer
    /// tokens, the session cookie already constraining who can use them.
    DpopClient,
    /// The client cannot verify ID tokens: the BFF signs users in with
    /// them. Build it with an issuer, or with
    /// [`AuthorizationServerEndpoints::jwks`](crate::client::AuthorizationServerEndpoints::jwks)
    /// or [`with_id_token_keys`](crate::client::DirectClientOptions::with_id_token_keys)
    /// and an expected issuer.
    UnverifiedIdTokens,
    /// A cookie no browser would accept.
    Cookie(CookieConfigError),
    /// Paths outside a non-empty base path.
    StrayPaths {
        /// The base path.
        base_path: String,
        /// `name ("path")` for each stray path.
        stray: Vec<String>,
    },
    /// A path that is not absolute (it must start with `/`), or two routes
    /// at the same path, which no router can mount.
    Path {
        /// The path option, such as `login` or `base_path`.
        name: &'static str,
        /// What is wrong with it.
        problem: &'static str,
    },
    /// A duration that must be longer than zero, or at most 400 days.
    Duration {
        /// The option.
        field: &'static str,
        /// What is wrong with it.
        problem: &'static str,
    },
    /// The session cookie would expire before the session behind it.
    CookieShorterThanSession {
        /// The cookie's `Max-Age`, in seconds.
        cookie_seconds: u64,
        /// The session's lifetime, in seconds.
        session_seconds: u64,
        /// Whether the store's own bound sets the session's lifetime.
        store_drives_it: bool,
    },
    /// The session store reports a maximum age of zero.
    ZeroStoreMaxAge,
    /// Back-channel logout with a store that cannot find sessions by
    /// subject.
    BackchannelNeedsStatefulStore,
    /// A zero size or count.
    Zero {
        /// The option.
        field: &'static str,
    },
    /// An authorize parameter name the login flow cannot take.
    AuthorizeParam {
        /// `extra_params` or `forwarded_params`.
        option: &'static str,
        /// The name.
        name: String,
        /// Why.
        problem: AuthorizeParamProblem,
    },
    /// A pinned `max_age` that is not a non-negative integer.
    MaxAgeNotInteger {
        /// The name as given.
        name: String,
        /// The value.
        value: String,
    },
    /// A proxy target that is not an absolute URL.
    ProxyTarget {
        /// The target as given.
        target: String,
    },
    /// A proxy `forward_headers` entry that is not a header name.
    ProxyHeader {
        /// The entry as given.
        name: String,
    },
}

/// Why an authorize parameter name was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthorizeParamProblem {
    /// Not letters, digits, `_` and `-` only.
    Malformed,
    /// A name the login flow sets itself.
    Reserved,
    /// `acr_values` or `max_age` among the forwarded names.
    AuthenticationControl,
    /// `scope` pinned while the BFF's own scope is set.
    ScopeSetTwice,
    /// Forwarded and pinned at once; the pinned name as given.
    ForwardedAndPinned(String),
}

/// The names the login flow reserves: the client's own, except `scope`,
/// plus `response_mode`.
pub(crate) const RESERVED_AUTHORIZE_PARAMS: [&str; 10] = [
    "response_type",
    "client_id",
    "redirect_uri",
    "state",
    "code_challenge",
    "code_challenge_method",
    "nonce",
    "request",
    "request_uri",
    "response_mode",
];

impl fmt::Display for BffConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingSpawn => f.write_str(
                "the BFF needs a spawn function (tokio::spawn in an axum app): each \
                 token refresh runs on it, so a dropped request cannot lose rotated tokens",
            ),
            Self::DpopClient => f.write_str(
                "the BFF needs a client without DPoP: the browser never holds the BFF's \
                 tokens, so the session cookie already constrains who can use them, and \
                 the BFF sends its tokens as bearer tokens",
            ),
            Self::UnverifiedIdTokens => f.write_str(
                "the BFF signs users in with ID tokens, which must be verified: build its \
                 client with an issuer, or with endpoints.jwks or id_token_keys and \
                 expected_issuer",
            ),
            Self::Cookie(error) => error.fmt(f),
            Self::StrayPaths { base_path, stray } => write!(
                f,
                "BFF paths must sit under base_path {base_path:?}, but {} {} not. \
                 Adapters strip the base to mount each handler while login_continuation \
                 and the session probe's logoutUrl hand out the unstripped paths, so a \
                 stray path is served at one URL and advertised at another. Move it \
                 under \"{base_path}/\", or set base_path to \"\" to mount every path \
                 verbatim.",
                stray.join(", "),
                if stray.len() == 1 { "does" } else { "do" }
            ),
            Self::Path { name, problem } => write!(f, "BFF path {name} {problem}"),
            Self::Duration { field, problem } => write!(f, "{field} {problem}"),
            Self::CookieShorterThanSession {
                cookie_seconds,
                session_seconds,
                store_drives_it,
            } => {
                write!(
                    f,
                    "the session cookie's Max-Age ({cookie_seconds}s) is shorter than the \
                     session lifetime ({session_seconds}s): the browser drops the cookie \
                     while the session stays active and listed, so the user is signed out \
                     with no way to reach the session they still have. "
                )?;
                if *store_drives_it {
                    write!(
                        f,
                        "Set session_max_age to {session_seconds}s so it matches the \
                         session store's max age, or lower that max age."
                    )
                } else {
                    f.write_str(
                        "Raise the cookie's max_age, lower session_max_age (and the \
                         store's max age) to match, or use CookieMaxAge::Session for a \
                         deliberately ephemeral cookie.",
                    )
                }
            }
            Self::ZeroStoreMaxAge => f.write_str(
                "the session store reports a max age of zero, so no session would ever read",
            ),
            Self::BackchannelNeedsStatefulStore => f.write_str(
                "backchannel logout requires a SessionStore whose backchannel_logout() \
                 answers a store (a stateful store); the stateless \
                 EncryptedCookieSessionStore cannot enumerate sessions",
            ),
            Self::Zero { field } => write!(f, "{field} must be at least 1"),
            Self::ProxyTarget { target } => {
                write!(f, "the proxy target {target:?} is not an absolute URL")
            }
            Self::ProxyHeader { name } => {
                write!(
                    f,
                    "the proxy forward_headers entry {name:?} is not a header name"
                )
            }
            Self::AuthorizeParam {
                option,
                name,
                problem,
            } => match problem {
                AuthorizeParamProblem::Malformed => write!(
                    f,
                    "{option} may not use {name:?} as an authorize-parameter name: a name \
                     is letters, digits, `_` and `-` only, the names the client accepts at \
                     sign-in"
                ),
                AuthorizeParamProblem::Reserved => write!(
                    f,
                    "{option} may not name the authorize parameter {name:?}. The login flow \
                     reserves {}, and must be the only source of their values. None of \
                     them has a supported override.",
                    RESERVED_AUTHORIZE_PARAMS.join(", ")
                ),
                AuthorizeParamProblem::AuthenticationControl => write!(
                    f,
                    "forwarded_params may not name the authentication control {name:?}; \
                     pin it in extra_params so the server chooses the assurance and \
                     freshness requirements"
                ),
                AuthorizeParamProblem::ScopeSetTwice => write!(
                    f,
                    "extra_params may not set {name:?} while the BFF's scope is set: both \
                     fix the scope every authorize request carries. Keep scope, which is \
                     also the value the login flow records as the scope it requested."
                ),
                AuthorizeParamProblem::ForwardedAndPinned(pinned) => write!(
                    f,
                    "forwarded_params may not list {name:?} while extra_params sets \
                     {pinned:?}: one pins the value every authorize request carries and \
                     the other lets the browser choose it. Names are compared \
                     case-insensitively."
                ),
            },
            Self::MaxAgeNotInteger { name, value } => write!(
                f,
                "extra_params pins {name:?} to {value:?}, which is not a non-negative \
                 integer number of seconds; the callback could not check the ID token's \
                 auth_time against it"
            ),
        }
    }
}

impl std::error::Error for BffConfigError {}

impl From<CookieConfigError> for BffConfigError {
    fn from(error: CookieConfigError) -> Self {
        Self::Cookie(error)
    }
}
