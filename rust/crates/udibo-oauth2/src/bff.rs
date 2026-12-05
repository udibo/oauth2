//! Backend-for-frontend: server-held tokens for single-page apps. The
//! browser holds only a session cookie; the BFF keeps the tokens in a
//! [`SessionStore`], refreshes them, and attaches them to API calls.
//!
//! Two session stores ship: [`MemorySessionStore`], stateful and in-process,
//! for one process, tests and development; and
//! [`EncryptedCookieSessionStore`], stateless, whose cookie is the sealed
//! session itself. For a database or cache, implement [`SessionStore`], plus
//! [`RefreshLockStore`] when more than one instance shares it, and run
//! `udibo-oauth2-testing`'s session-store contract suite against it.
//!
//! A raw "token in cookie" store is deliberately not shipped: a leaked log
//! line holding the cookie would be a working bearer token.

mod auth_request_store;
mod config;
mod cookie_session;
mod cookies;
mod core;
mod memory_session;
mod rotated;
mod session_store;

#[cfg(feature = "resource")]
#[cfg_attr(docsrs, doc(cfg(feature = "resource")))]
pub use self::core::protect::Protected;
pub use self::core::proxy::{
    BffProxy, DEFAULT_PROXY_FORWARD_HEADERS, ProxyAnswer, ProxyOptions, ProxyPathError,
    ProxyRequest, ProxyStep, build_downstream_headers, build_upstream_headers,
    is_invalid_token_challenge, resolve_forward_headers, resolve_proxy_url,
};
pub use self::core::{AttachToken, Bff, BffBuilder, SessionRead};
pub use auth_request_store::{
    AUTH_REQUEST_COOKIE_KEY_INFO, AuthRequestStorageFactory, DEFAULT_AUTH_REQUEST_COOKIE_TTL,
    DEFAULT_MAX_PENDING, EncryptedCookieAuthRequestStorage,
    EncryptedCookieAuthRequestStorageBuilder, MemoryAuthRequestStorageFactory,
};
pub use config::{
    AuthorizeParamProblem, BackchannelLogout, BackchannelLogoutSubject, BffCallbackError,
    BffConfigError, BffCookieOptions, BffPaths, CookieMaxAge, CsrfOptions, DEFAULT_MAX_BODY_BYTES,
    LogoutTokenVerifier, OnCallbackError, ResolveOrigin, ResolveUser, RotatedCookieGrace,
    SessionCookieTooLarge, SessionMode, Spawn,
};
pub use cookie_session::{
    CookieStoreConfigError, EncryptedCookieSessionStore, EncryptedCookieSessionStoreBuilder,
    SESSION_COOKIE_KEY_INFO,
};
pub use cookies::{CookieConfigError, CookieJar, CookieOptions, MAX_COOKIE_AGE, SameSite};
pub use memory_session::MemorySessionStore;
pub use session_store::{
    BackchannelLogoutStore, DEFAULT_SESSION_MAX_AGE, LockedRefresh, LogoutCriteria, RefreshLease,
    RefreshLockStore, SessionData, SessionStore, with_refresh_lock,
};
