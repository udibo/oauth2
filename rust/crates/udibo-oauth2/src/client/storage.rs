//! The storage a `DirectClient` keeps its state in: the current token
//! bundle, the refresh token in its own store so it can live somewhere else,
//! and a short-lived map from each authorization request's `state` to the
//! PKCE verifier and return address it was built with.
//!
//! The memory implementations here live only as long as the process: use
//! them for a single process, tests and local development.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;

use crate::clock::{Clock, SystemClock};
use crate::error::ServiceError;
use crate::models::TokenType;
use crate::secret::SecretString;

/// How long [`MemoryAuthRequestStorage`] keeps a record by default.
pub const DEFAULT_AUTH_REQUEST_TTL: Duration = Duration::from_secs(10 * 60);

/// How many records [`MemoryAuthRequestStorage`] holds at once by default.
pub const DEFAULT_MAX_AUTH_REQUESTS: NonZeroUsize = match NonZeroUsize::new(1000) {
    Some(value) => value,
    None => NonZeroUsize::MIN,
};

/// The fields the client stores as one unit.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TokenBundle {
    /// The current access token.
    pub access_token: SecretString,
    /// When the access token expires.
    pub access_token_expires_at: Option<SystemTime>,
    /// The granted scope, space-delimited.
    pub scope: Option<String>,
    /// `DPoP` when the token is bound to the client's DPoP key.
    pub token_type: TokenType,
    /// The OpenID Connect ID token, which the client verified on receipt.
    pub id_token: Option<SecretString>,
}

impl TokenBundle {
    /// A bearer bundle for `access_token`, with no expiry, scope or ID token.
    pub fn new(access_token: impl Into<SecretString>) -> Self {
        Self {
            access_token: access_token.into(),
            access_token_expires_at: None,
            scope: None,
            token_type: TokenType::Bearer,
            id_token: None,
        }
    }
}

/// Stores the current token bundle.
///
/// # Errors
///
/// Each method returns a [`ServiceError`] when the storage fails; `?` converts
/// any error into one.
#[async_trait]
pub trait TokenStorage: Send + Sync {
    /// The stored bundle, or `None` when none is stored.
    async fn get(&self) -> Result<Option<TokenBundle>, ServiceError>;
    /// Replaces the stored bundle with `value`.
    async fn set(&self, value: TokenBundle) -> Result<(), ServiceError>;
    /// Discards the stored bundle.
    async fn clear(&self) -> Result<(), ServiceError>;
}

/// Stores the refresh token apart from the access token, so it can outlive
/// wherever [`TokenStorage`] keeps the short-lived access token.
///
/// # Errors
///
/// Each method returns a [`ServiceError`] when the storage fails.
#[async_trait]
pub trait RefreshTokenStorage: Send + Sync {
    /// The stored refresh token, or `None` when none is stored.
    async fn get(&self) -> Result<Option<SecretString>, ServiceError>;
    /// Replaces the stored refresh token with `value`.
    async fn set(&self, value: SecretString) -> Result<(), ServiceError>;
    /// Discards the stored refresh token.
    async fn clear(&self) -> Result<(), ServiceError>;
}

/// The `max_age` a sign-in request carried, as recorded with it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum RecordedMaxAge {
    /// Nothing was recorded, so the callback falls back to the `max_age` it
    /// pins itself.
    #[default]
    NotRecorded,
    /// The request carried no `max_age`.
    NotRequested,
    /// The request carried this `max_age`, in seconds.
    Seconds(u64),
}

impl RecordedMaxAge {
    /// The record for a request that carried `max_age`, or none.
    #[must_use]
    pub fn requested(max_age: Option<u64>) -> Self {
        max_age.map_or(Self::NotRequested, Self::Seconds)
    }
}

/// Correlates an authorization redirect with its callback.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct AuthRequestRecord {
    /// The PKCE code verifier paired with the `code_challenge` sent to the
    /// authorization endpoint.
    pub code_verifier: SecretString,
    /// The application URL to go to after the callback.
    pub return_to: Option<String>,
    /// The scope requested, space-delimited.
    pub scope: Option<String>,
    /// The `max_age` the request carried. A backend-for-frontend checks the
    /// ID token's `auth_time` against it.
    pub max_age: RecordedMaxAge,
    /// Whether the browser chose this request's `scope`. A
    /// backend-for-frontend records it beside `max_age`.
    pub scope_forwarded: Option<bool>,
    /// The session a backend-for-frontend found at sign-in, which the
    /// callback ends. A session credential: never log it.
    pub replaces_session: Option<SecretString>,
    /// When the request was created.
    pub created_at: SystemTime,
}

impl AuthRequestRecord {
    /// A record for `code_verifier` created at `created_at`, with nothing
    /// else recorded.
    pub fn new(code_verifier: impl Into<SecretString>, created_at: SystemTime) -> Self {
        Self {
            code_verifier: code_verifier.into(),
            return_to: None,
            scope: None,
            max_age: RecordedMaxAge::NotRecorded,
            scope_forwarded: None,
            replaces_session: None,
            created_at,
        }
    }
}

/// A short-lived map from an authorization request's `state` to the record
/// it was built with. It must survive the redirect round trip and must never
/// hold access or refresh tokens. `run_auth_request_storage_contract_tests!`
/// in `udibo-oauth2-testing` checks an implementation.
///
/// # Errors
///
/// Each method returns a [`ServiceError`] when the storage fails.
#[async_trait]
pub trait AuthRequestStorage: Send + Sync {
    /// The record for `state`, or `None`. An implementation may also answer
    /// `None` for, and prune, a record it deems expired.
    async fn get(&self, state: &str) -> Result<Option<AuthRequestRecord>, ServiceError>;

    /// Stores `value` under `state` before the redirect.
    async fn set(&self, state: &str, value: AuthRequestRecord) -> Result<(), ServiceError>;

    /// Returns the record for `state` and removes it in one atomic step. The
    /// client claims a record this way before it calls the token endpoint,
    /// so of two callbacks racing on one `state` only one gets it.
    ///
    /// The default reads, then deletes, which lets concurrent callers that
    /// both read before either deletes redeem one record twice. Override it
    /// with the store's own atomic primitive (`GETDEL`,
    /// `DELETE ... RETURNING`) whenever the store is shared.
    async fn take(&self, state: &str) -> Result<Option<AuthRequestRecord>, ServiceError> {
        let record = self.get(state).await?;
        self.delete(state).await?;
        Ok(record)
    }

    /// Removes one record.
    async fn delete(&self, state: &str) -> Result<(), ServiceError>;

    /// Removes every record; the client calls it whenever it clears its
    /// session. A store shared between users may remove only expired
    /// records instead, so one user's sign-out does not cancel another's
    /// sign-in.
    async fn clear(&self) -> Result<(), ServiceError>;
}

#[async_trait]
impl<S: TokenStorage + ?Sized> TokenStorage for Arc<S> {
    async fn get(&self) -> Result<Option<TokenBundle>, ServiceError> {
        (**self).get().await
    }
    async fn set(&self, value: TokenBundle) -> Result<(), ServiceError> {
        (**self).set(value).await
    }
    async fn clear(&self) -> Result<(), ServiceError> {
        (**self).clear().await
    }
}

#[async_trait]
impl<S: RefreshTokenStorage + ?Sized> RefreshTokenStorage for Arc<S> {
    async fn get(&self) -> Result<Option<SecretString>, ServiceError> {
        (**self).get().await
    }
    async fn set(&self, value: SecretString) -> Result<(), ServiceError> {
        (**self).set(value).await
    }
    async fn clear(&self) -> Result<(), ServiceError> {
        (**self).clear().await
    }
}

#[async_trait]
impl<S: AuthRequestStorage + ?Sized> AuthRequestStorage for Arc<S> {
    async fn get(&self, state: &str) -> Result<Option<AuthRequestRecord>, ServiceError> {
        (**self).get(state).await
    }
    async fn set(&self, state: &str, value: AuthRequestRecord) -> Result<(), ServiceError> {
        (**self).set(state, value).await
    }
    async fn take(&self, state: &str) -> Result<Option<AuthRequestRecord>, ServiceError> {
        (**self).take(state).await
    }
    async fn delete(&self, state: &str) -> Result<(), ServiceError> {
        (**self).delete(state).await
    }
    async fn clear(&self) -> Result<(), ServiceError> {
        (**self).clear().await
    }
}

/// An in-memory [`TokenStorage`].
#[derive(Debug, Default)]
pub struct MemoryTokenStorage {
    bundle: Mutex<Option<TokenBundle>>,
}

impl MemoryTokenStorage {
    /// An empty storage.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl TokenStorage for MemoryTokenStorage {
    async fn get(&self) -> Result<Option<TokenBundle>, ServiceError> {
        Ok(lock(&self.bundle).clone())
    }
    async fn set(&self, value: TokenBundle) -> Result<(), ServiceError> {
        *lock(&self.bundle) = Some(value);
        Ok(())
    }
    async fn clear(&self) -> Result<(), ServiceError> {
        *lock(&self.bundle) = None;
        Ok(())
    }
}

/// An in-memory [`RefreshTokenStorage`].
#[derive(Debug, Default)]
pub struct MemoryRefreshTokenStorage {
    token: Mutex<Option<SecretString>>,
}

impl MemoryRefreshTokenStorage {
    /// An empty storage.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl RefreshTokenStorage for MemoryRefreshTokenStorage {
    async fn get(&self) -> Result<Option<SecretString>, ServiceError> {
        Ok(lock(&self.token).clone())
    }
    async fn set(&self, value: SecretString) -> Result<(), ServiceError> {
        *lock(&self.token) = Some(value);
        Ok(())
    }
    async fn clear(&self) -> Result<(), ServiceError> {
        *lock(&self.token) = None;
        Ok(())
    }
}

/// An in-memory [`AuthRequestStorage`].
///
/// Every write first prunes records older than the TTL, then evicts the
/// oldest-written records beyond the cap, so neither sign-ins that never
/// return nor a burst of sign-in starts can grow a long-running server
/// without bound. Pruning assumes each record's `created_at` is the time of
/// its write. A deployment with more than one instance needs storage they
/// share instead.
pub struct MemoryAuthRequestStorage {
    ttl: Option<Duration>,
    max_entries: Option<NonZeroUsize>,
    clock: Arc<dyn Clock>,
    records: Mutex<Records>,
}

#[derive(Default)]
struct Records {
    next_write: u64,
    by_state: HashMap<String, (u64, AuthRequestRecord)>,
    by_write: BTreeMap<u64, String>,
}

impl Records {
    fn remove(&mut self, state: &str) -> Option<AuthRequestRecord> {
        let (write, record) = self.by_state.remove(state)?;
        self.by_write.remove(&write);
        Some(record)
    }
}

impl MemoryAuthRequestStorage {
    /// An empty storage keeping records for [`DEFAULT_AUTH_REQUEST_TTL`],
    /// at most [`DEFAULT_MAX_AUTH_REQUESTS`] at once, on the system clock.
    #[must_use]
    pub fn new() -> Self {
        Self {
            ttl: Some(DEFAULT_AUTH_REQUEST_TTL),
            max_entries: Some(DEFAULT_MAX_AUTH_REQUESTS),
            clock: Arc::new(SystemClock),
            records: Mutex::new(Records::default()),
        }
    }

    /// Sets the age past which a record is pruned on the next write; `None`
    /// never prunes.
    #[must_use]
    pub fn with_ttl(mut self, ttl: Option<Duration>) -> Self {
        self.ttl = ttl;
        self
    }

    /// Sets the most records held at once; a write beyond it evicts the
    /// oldest-written record, failing that sign-in with an unknown `state`.
    /// `None` never evicts by count.
    #[must_use]
    pub fn with_max_entries(mut self, max_entries: Option<NonZeroUsize>) -> Self {
        self.max_entries = max_entries;
        self
    }

    /// Sets the time source for record expiry.
    #[must_use]
    pub fn with_clock(mut self, clock: impl Clock + 'static) -> Self {
        self.clock = Arc::new(clock);
        self
    }

    fn prune_expired(&self, records: &mut Records) {
        let Some(ttl) = self.ttl else {
            return;
        };
        let Some(cutoff) = self.clock.now().checked_sub(ttl) else {
            return;
        };
        while let Some((_, state)) = records.by_write.first_key_value() {
            let state = state.clone();
            let expired = records
                .by_state
                .get(&state)
                .is_some_and(|(_, record)| record.created_at < cutoff);
            if !expired {
                return;
            }
            records.remove(&state);
        }
    }

    fn evict_overflow(&self, records: &mut Records) {
        let Some(max_entries) = self.max_entries else {
            return;
        };
        while records.by_state.len() > max_entries.get() {
            let Some((_, state)) = records.by_write.pop_first() else {
                return;
            };
            records.by_state.remove(&state);
        }
    }
}

impl Default for MemoryAuthRequestStorage {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for MemoryAuthRequestStorage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MemoryAuthRequestStorage")
            .field("ttl", &self.ttl)
            .field("max_entries", &self.max_entries)
            .field("records", &lock(&self.records).by_state.len())
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl AuthRequestStorage for MemoryAuthRequestStorage {
    async fn get(&self, state: &str) -> Result<Option<AuthRequestRecord>, ServiceError> {
        Ok(lock(&self.records)
            .by_state
            .get(state)
            .map(|(_, record)| record.clone()))
    }

    async fn set(&self, state: &str, value: AuthRequestRecord) -> Result<(), ServiceError> {
        let mut records = lock(&self.records);
        self.prune_expired(&mut records);
        records.remove(state);
        let write = records.next_write;
        records.next_write += 1;
        records.by_write.insert(write, state.to_owned());
        records.by_state.insert(state.to_owned(), (write, value));
        self.evict_overflow(&mut records);
        Ok(())
    }

    async fn take(&self, state: &str) -> Result<Option<AuthRequestRecord>, ServiceError> {
        Ok(lock(&self.records).remove(state))
    }

    async fn delete(&self, state: &str) -> Result<(), ServiceError> {
        lock(&self.records).remove(state);
        Ok(())
    }

    async fn clear(&self) -> Result<(), ServiceError> {
        let mut records = lock(&self.records);
        records.by_state.clear();
        records.by_write.clear();
        Ok(())
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests;
