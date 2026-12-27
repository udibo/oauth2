use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use futures_util::future::BoxFuture;
use std::future::Future;

use crate::client::{TokenBundle, UserInfoClaims};
use crate::error::{ErrorCode, OAuth2Error, ServiceError};
use crate::secret::SecretString;

/// The default session lifetime, 14 days, shared by
/// [`EncryptedCookieSessionStore`](super::EncryptedCookieSessionStore) and
/// the BFF, so a BFF built with neither configured has a cookie and a
/// server-side session that expire together.
pub const DEFAULT_SESSION_MAX_AGE: Duration = Duration::from_secs(14 * 24 * 60 * 60);

/// What a BFF keeps per session.
#[derive(Clone, PartialEq)]
#[non_exhaustive]
pub struct SessionData {
    /// The current token bundle.
    pub tokens: TokenBundle,
    /// The refresh token, when one was issued.
    pub refresh_token: Option<SecretString>,
    /// User claims the session endpoint shows the browser instead of
    /// tokens: the ID token's claims at sign-in, or what the BFF's user
    /// resolver answered.
    pub user: Option<UserInfoClaims>,
    /// The OP session id (the ID token's `sid`), which back-channel logout
    /// targets.
    pub sid: Option<SecretString>,
    /// The OP subject (the ID token's `sub`), kept apart from `user`, which
    /// the BFF's user resolver may replace with the application's own id.
    /// Back-channel logout matches on it; a session stored before it existed
    /// falls back to `user.sub`.
    pub sub: Option<String>,
    /// The OP issuer (the ID token's `iss`). With `sub`, what a refreshed
    /// ID token is checked against when the session no longer holds the ID
    /// token it signed in with.
    pub iss: Option<String>,
    /// When the session was created; it carries the session's absolute age.
    pub created_at: SystemTime,
    /// When the session was last written.
    pub updated_at: SystemTime,
}

// The application profile may repeat the OP session id or other private claims.
impl std::fmt::Debug for SessionData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionData")
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish_non_exhaustive()
    }
}

impl SessionData {
    /// A session for `tokens`, created and updated at `now`.
    pub fn new(tokens: TokenBundle, now: SystemTime) -> Self {
        Self {
            tokens,
            refresh_token: None,
            user: None,
            sid: None,
            sub: None,
            iss: None,
            created_at: now,
            updated_at: now,
        }
    }
}

/// Session persistence for the BFF.
///
/// A store is stateful (the cookie holds an id; the data lives server-side)
/// or stateless (the cookie holds the sealed data). `create` and `update`
/// answer the cookie value to set.
///
/// The optional capabilities are accessors: a store that has one answers
/// `Some(self)`. A wrapper around a store must forward them, or the BFF
/// silently loses that capability.
///
/// # Errors
///
/// Each method answers a [`ServiceError`] when the storage fails; `?` converts
/// any error into one.
#[async_trait]
pub trait SessionStore: Send + Sync {
    /// Stores a new session and answers its cookie value.
    async fn create(&self, data: SessionData) -> Result<String, ServiceError>;

    /// The session `cookie_value` names, or `None` for an unknown, expired,
    /// malformed or foreign value. A garbage cookie is `Ok(None)`, never an
    /// error.
    async fn read(&self, cookie_value: &str) -> Result<Option<SessionData>, ServiceError>;

    /// Replaces the session's data and answers the cookie value to set,
    /// which a stateful store keeps and a stateless one changes. A stateful
    /// store refuses a missing, expired or revoked session with
    /// `invalid_grant`, atomically: an update never creates or restores a
    /// session.
    async fn update(&self, cookie_value: &str, data: SessionData) -> Result<String, ServiceError>;

    /// Ends the session `cookie_value` names.
    async fn destroy(&self, cookie_value: &str) -> Result<(), ServiceError>;

    /// The age past which this store stops honoring a session, when it
    /// enforces one. The BFF refuses a session cookie that would die first.
    /// Advertise one only when `read` enforces it; the contract suite checks.
    fn max_age(&self) -> Option<Duration> {
        None
    }

    /// The refresh lock, for a store more than one instance shares.
    fn refresh_lock(&self) -> Option<&dyn RefreshLockStore> {
        None
    }

    /// Destroying sessions by subject or OP session id, for a back-channel
    /// logout receiver. A stateless store cannot.
    fn backchannel_logout(&self) -> Option<&dyn BackchannelLogoutStore> {
        None
    }

    /// Whether the cookie value is the sealed session itself, as
    /// [`EncryptedCookieSessionStore`](super::EncryptedCookieSessionStore)'s
    /// is, rather than an id. The BFF then never records the cookie value in
    /// a pending sign-in or the login-state cookie. A wrapper must forward
    /// it.
    fn keeps_session_in_cookie(&self) -> bool {
        false
    }
}

/// Which sessions a validated logout token targets.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct LogoutCriteria {
    /// The OP subject: every session of `sub` when `sid` is absent, and the
    /// sessions of `sub` that recorded no `sid` when it is present.
    pub sub: Option<String>,
    /// The OP session id: the sessions with this `sid` when present.
    pub sid: Option<SecretString>,
}

impl LogoutCriteria {
    /// Criteria naming `sub` and `sid`.
    pub fn new(sub: Option<String>, sid: Option<String>) -> Self {
        Self {
            sub,
            sid: sid.map(SecretString::from),
        }
    }

    /// Whether these criteria name `data`: its OP session id equals `sid`,
    /// or, when there is no `sid` or the session recorded none, its OP
    /// subject equals `sub`. The OP subject is [`SessionData::sub`], falling
    /// back to `user.sub` for a session stored before that field existed. A
    /// [`BackchannelLogoutStore`] that filters in its own query applies the
    /// same rule.
    pub fn matches(&self, data: &SessionData) -> bool {
        if let Some(sid) = &self.sid {
            if sid.is_empty() || crate::secret::is_secret_placeholder(sid.expose_secret()) {
                return false;
            }
            if let Some(stored) = &data.sid {
                return stored == sid;
            }
        }
        let Some(sub) = &self.sub else {
            return false;
        };
        let subject = data.sub.as_deref().or_else(|| {
            data.user
                .as_ref()
                .and_then(|user| user.get("sub"))
                .and_then(|value| value.as_str())
        });
        subject == Some(sub.as_str())
    }
}

/// Ends sessions for an OIDC back-channel logout.
#[async_trait]
pub trait BackchannelLogoutStore: Send + Sync {
    /// Destroys the sessions [`LogoutCriteria::matches`] names and answers
    /// how many it destroyed. Index `sid` and the OP `sub`.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn destroy_by_logout(&self, criteria: &LogoutCriteria) -> Result<u64, ServiceError>;
}

/// The refresh a [`RefreshLockStore`] runs under its lock. It is `'static`
/// because the BFF runs it on a spawned task, so a dropped request cannot
/// cancel it between the token request and saving the rotated tokens.
pub type LockedRefresh = Box<dyn FnOnce(Arc<dyn RefreshLease>) -> BoxFuture<'static, ()> + Send>;

/// One token refresh at a time per session, across every instance that
/// shares the store.
///
/// Without it, the BFF shares a refresh only within one instance; two
/// instances refreshing one session both spend its refresh token, and a
/// server that rotates refresh tokens signs the user out.
#[async_trait]
pub trait RefreshLockStore: Send + Sync {
    /// Runs `refresh` while no other call for `cookie_value`, on any
    /// instance, holds the lock, and releases it when `refresh` finishes.
    /// Calls for other sessions never wait on each other.
    ///
    /// - Key the lock as the store keys the session record (its digest,
    ///   never the raw cookie), and keep it beside the record so the lease's
    ///   writes are one compare-and-set.
    /// - The lock must not block `read`, `update` or `destroy`: `refresh`
    ///   uses them.
    /// - Pass `refresh` a [`RefreshLease`] that acts only while this call
    ///   holds the lock.
    /// - When this future is dropped, release the lock if you can. A
    ///   persistent store cannot release from a drop, so it must expire the
    ///   lock: after the longest refresh (with a cold discovery cache about
    ///   30 seconds) plus its own I/O, or renewed while `refresh` runs.
    ///   Renewal must never cancel `refresh`; a lost lease makes its writes
    ///   fail instead.
    /// - Never hold a database transaction open across `refresh`: it spans a
    ///   network call.
    ///
    /// # Errors
    ///
    /// When the lock cannot be taken within a bound the store chooses; the
    /// BFF then answers 502 `temporarily_unavailable` and keeps the session.
    async fn with_refresh_lock(
        &self,
        cookie_value: &str,
        refresh: LockedRefresh,
    ) -> Result<(), ServiceError>;
}

/// The fence a [`RefreshLockStore`] hands the refresh it runs. It is current
/// from when its call takes the lock until the call releases it or another
/// call takes it, and never current again after that.
///
/// Check currency in the store, by compare-and-set on a lease token kept
/// with the session record, never by a timer in the holder: a holder that
/// stalled cannot tell it lost the lock.
#[async_trait]
pub trait RefreshLease: Send + Sync {
    /// Writes the locked session like [`SessionStore::update`], in one
    /// atomic step that also checks the lease is current, and answers the
    /// cookie value to set.
    ///
    /// # Errors
    ///
    /// `invalid_grant` when the lease is no longer current or the session
    /// is gone; it never creates or restores a session. A store failure.
    async fn update(&self, data: SessionData) -> Result<String, ServiceError>;

    /// Destroys the locked session, in one atomic step, only while the
    /// lease is current and the session still stores `refresh_token`; the
    /// BFF calls it after the authorization server refused that token.
    /// Answers whether it destroyed the session.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn destroy(&self, refresh_token: &str) -> Result<bool, ServiceError>;
}

/// Runs `refresh` under `store`'s lock for `cookie_value` and answers what
/// it returned.
///
/// When `refresh` ran to completion and the store then failed (releasing
/// the lock, say), this still answers `refresh`'s value and logs the store's
/// error: the tokens in it may already be rotated at the server, and
/// dropping them would sign the user out.
///
/// # Errors
///
/// The store's error when `refresh` did not complete, and an
/// `server_error` when the store answered success without running it.
pub async fn with_refresh_lock<T, F, Fut>(
    store: &dyn RefreshLockStore,
    cookie_value: &str,
    refresh: F,
) -> Result<T, OAuth2Error>
where
    T: Send + 'static,
    F: FnOnce(Arc<dyn RefreshLease>) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    let slot: Arc<Mutex<Option<T>>> = Arc::new(Mutex::new(None));
    let filled = slot.clone();
    let locked: LockedRefresh = Box::new(move |lease| {
        Box::pin(async move {
            let value = refresh(lease).await;
            *filled.lock().unwrap_or_else(PoisonError::into_inner) = Some(value);
        })
    });
    let outcome = store.with_refresh_lock(cookie_value, locked).await;
    let value = slot.lock().unwrap_or_else(PoisonError::into_inner).take();
    match (value, outcome) {
        (Some(value), Ok(())) => Ok(value),
        (Some(value), Err(error)) => {
            tracing::warn!(
                error = %error,
                "the session store failed after a locked refresh completed"
            );
            Ok(value)
        }
        (None, Err(error)) => Err(error.into()),
        (None, Ok(())) => Err(OAuth2Error::new(
            ErrorCode::Server,
            "the session store's refresh lock did not run the refresh",
        )),
    }
}
