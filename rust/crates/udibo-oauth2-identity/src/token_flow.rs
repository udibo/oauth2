//! Single-use, expiring tokens for email verification, password reset,
//! account unlock and sign-in links: mint 32 random bytes, store only their
//! SHA-256, hand the raw token to the app to deliver, then validate or
//! consume it once.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use serde_json::{Map, Value};
use udibo_oauth2::clock::{Clock, SystemClock};
use udibo_oauth2::crypto::{random_token, sha256_hash};
use udibo_oauth2::secret::SecretString;

use crate::encoding::add_span;
use crate::error::IdentityError;

/// Conventional token purposes. A purpose is any string; these are the ones
/// the identity service uses.
#[derive(Clone, Copy, Debug)]
pub struct TokenPurpose;

impl TokenPurpose {
    /// `email-verification`.
    pub const EMAIL_VERIFICATION: &'static str = "email-verification";
    /// `password-reset`.
    pub const PASSWORD_RESET: &'static str = "password-reset";
    /// `account-unlock`.
    pub const ACCOUNT_UNLOCK: &'static str = "account-unlock";
    /// `signin`.
    pub const SIGN_IN: &'static str = "signin";
}

/// A stored token record. It holds the token's hash, never the raw token.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct TokenFlowRecord {
    /// The SHA-256 of the raw token in lowercase hex: the storage key.
    pub token_hash: String,
    /// What the token authorizes, such as [`TokenPurpose::PASSWORD_RESET`].
    pub purpose: String,
    /// The subject the token acts on, typically a user id.
    pub subject: String,
    /// Extra payload, such as the email being verified or a sign-in link's
    /// binding. A store must persist every key: identity flows check keys
    /// beyond `email`.
    pub data: Option<Map<String, Value>>,
    /// When the token expires.
    pub expires_at: SystemTime,
    /// When it was consumed, or `None` while it is still usable.
    pub consumed_at: Option<SystemTime>,
    /// When it was created.
    pub created_at: SystemTime,
}

impl TokenFlowRecord {
    /// An unconsumed record with no data.
    pub fn new(
        token_hash: impl Into<String>,
        purpose: impl Into<String>,
        subject: impl Into<String>,
        expires_at: SystemTime,
        created_at: SystemTime,
    ) -> Self {
        Self {
            token_hash: token_hash.into(),
            purpose: purpose.into(),
            subject: subject.into(),
            data: None,
            expires_at,
            consumed_at: None,
            created_at,
        }
    }
}

/// App-owned persistence for [`TokenFlowService`], keyed by `token_hash`.
/// Check an implementation with the `token-flow-store` contract suite in
/// `udibo-oauth2-testing`.
#[async_trait]
pub trait TokenFlowStore: Send + Sync {
    /// Persists a new record.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn save(&self, record: TokenFlowRecord) -> Result<(), IdentityError>;

    /// The record stored under `token_hash`, whatever its state: expired and
    /// consumed records included, so the service can tell them apart.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn get(&self, token_hash: &str) -> Result<Option<TokenFlowRecord>, IdentityError>;

    /// Stamps `consumed_at` and answers `true` only when the record exists
    /// and is unconsumed, as one conditional write (`UPDATE … WHERE
    /// consumed_at IS NULL`, checking the row count). This is what makes a
    /// link single-use under concurrent redemption.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn mark_consumed(
        &self,
        token_hash: &str,
        consumed_at: SystemTime,
    ) -> Result<bool, IdentityError>;

    /// Deletes every pending record for `(purpose, subject)`, keeping
    /// consumed ones so they still read as consumed.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn delete_by_subject(&self, purpose: &str, subject: &str) -> Result<(), IdentityError>;

    /// Deletes every pending record for the record's `(purpose, subject)` and
    /// saves `record`, as one atomic step: concurrent calls for one pair must
    /// leave exactly one of their records pending.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn replace_pending(&self, record: TokenFlowRecord) -> Result<(), IdentityError>;
}

/// What [`TokenFlowService::create`] mints.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct CreateTokenOptions {
    /// What the token authorizes.
    pub purpose: String,
    /// The subject the token acts on.
    pub subject: String,
    /// Extra payload to carry on the record.
    pub data: Option<Map<String, Value>>,
    /// How long the token lives.
    pub ttl: Duration,
    /// Invalidate the pair's other pending tokens, atomically with saving
    /// this one through [`TokenFlowStore::replace_pending`].
    pub invalidate_existing: bool,
}

impl CreateTokenOptions {
    /// A token for `purpose` and `subject` living `ttl`, with no data, that
    /// leaves other pending tokens alone.
    pub fn new(purpose: impl Into<String>, subject: impl Into<String>, ttl: Duration) -> Self {
        Self {
            purpose: purpose.into(),
            subject: subject.into(),
            data: None,
            ttl,
            invalidate_existing: false,
        }
    }

    /// Sets the payload.
    #[must_use]
    pub fn with_data(mut self, data: Map<String, Value>) -> Self {
        self.data = Some(data);
        self
    }

    /// Invalidates the pair's other pending tokens.
    #[must_use]
    pub fn invalidating_existing(mut self) -> Self {
        self.invalidate_existing = true;
        self
    }
}

/// The raw token to deliver, available only when it is created.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct CreatedToken {
    /// The raw token; it is never stored.
    pub token: SecretString,
    /// When it expires.
    pub expires_at: SystemTime,
}

/// What a valid token resolves to.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct ResolvedToken {
    /// The subject the token acts on.
    pub subject: String,
    /// The payload given at creation.
    pub data: Option<Map<String, Value>>,
}

/// Why a token does or does not redeem, from [`TokenFlowService::inspect`].
#[derive(Clone, Debug, PartialEq)]
pub enum TokenStatus {
    /// Usable.
    Valid(ResolvedToken),
    /// Unknown, or minted for another purpose.
    Invalid,
    /// Past its expiry.
    Expired,
    /// Already redeemed.
    Consumed,
}

impl TokenStatus {
    /// `valid`, `invalid`, `expired` or `consumed`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Valid(_) => "valid",
            Self::Invalid => "invalid",
            Self::Expired => "expired",
            Self::Consumed => "consumed",
        }
    }
}

/// Issues, validates and single-use-consumes purpose-scoped tokens.
///
/// ```
/// use std::sync::Arc;
/// use std::time::Duration;
/// use udibo_oauth2_identity::token_flow::{
///     CreateTokenOptions, MemoryTokenFlowStore, TokenFlowService, TokenPurpose,
/// };
///
/// # futures_executor::block_on(async {
/// let tokens = TokenFlowService::new(Arc::new(MemoryTokenFlowStore::new()));
/// let created = tokens
///     .create(CreateTokenOptions::new(TokenPurpose::PASSWORD_RESET, "u1", Duration::from_secs(3600)))
///     .await?;
/// let resolved = tokens
///     .consume(TokenPurpose::PASSWORD_RESET, created.token.expose_secret())
///     .await?;
/// assert_eq!(resolved.map(|r| r.subject).as_deref(), Some("u1"));
/// # Ok::<(), udibo_oauth2_identity::error::IdentityError>(())
/// # }).unwrap();
/// ```
#[derive(Clone)]
pub struct TokenFlowService {
    store: Arc<dyn TokenFlowStore>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for TokenFlowService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenFlowService")
            .field("clock", &self.clock)
            .finish_non_exhaustive()
    }
}

impl TokenFlowService {
    /// A service over `store`, on the system clock.
    pub fn new(store: Arc<dyn TokenFlowStore>) -> Self {
        Self {
            store,
            clock: Arc::new(SystemClock),
        }
    }

    /// Uses `clock` for expiry.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Drops every pending token for `(purpose, subject)` without redeeming
    /// one.
    ///
    /// # Errors
    ///
    /// The store's error.
    pub async fn invalidate(&self, purpose: &str, subject: &str) -> Result<(), IdentityError> {
        self.store.delete_by_subject(purpose, subject).await
    }

    /// Mints a token, storing its hash, and returns the raw token once.
    ///
    /// # Errors
    ///
    /// The store's error.
    pub async fn create(&self, options: CreateTokenOptions) -> Result<CreatedToken, IdentityError> {
        let token = SecretString::new(random_token(32));
        let now = self.clock.now();
        let expires_at = add_span(now, options.ttl);
        let record = TokenFlowRecord {
            token_hash: sha256_hash(token.expose_secret()),
            purpose: options.purpose,
            subject: options.subject,
            data: options.data,
            expires_at,
            consumed_at: None,
            created_at: now,
        };
        if options.invalidate_existing {
            self.store.replace_pending(record).await?;
        } else {
            self.store.save(record).await?;
        }
        Ok(CreatedToken { token, expires_at })
    }

    /// The token's subject and data without consuming it, or `None` when it
    /// is unknown, for another purpose, expired or consumed, without saying
    /// which.
    ///
    /// # Errors
    ///
    /// The store's error.
    pub async fn validate(
        &self,
        purpose: &str,
        token: &str,
    ) -> Result<Option<ResolvedToken>, IdentityError> {
        Ok(match self.inspect(purpose, token).await? {
            TokenStatus::Valid(resolved) => Some(resolved),
            _ => None,
        })
    }

    /// Validates and consumes the token. Only the caller whose
    /// [`TokenFlowStore::mark_consumed`] claimed the record gets it; a
    /// second or racing consume answers `None`.
    ///
    /// # Errors
    ///
    /// The store's error.
    pub async fn consume(
        &self,
        purpose: &str,
        token: &str,
    ) -> Result<Option<ResolvedToken>, IdentityError> {
        let token_hash = sha256_hash(token);
        let TokenStatus::Valid(resolved) =
            self.status_of(self.store.get(&token_hash).await?, purpose)
        else {
            return Ok(None);
        };
        if !self
            .store
            .mark_consumed(&token_hash, self.clock.now())
            .await?
        {
            return Ok(None);
        }
        Ok(Some(resolved))
    }

    /// Why the token does or does not redeem, without consuming it.
    ///
    /// # Errors
    ///
    /// The store's error.
    pub async fn inspect(&self, purpose: &str, token: &str) -> Result<TokenStatus, IdentityError> {
        Ok(self.status_of(self.store.get(&sha256_hash(token)).await?, purpose))
    }

    fn status_of(&self, record: Option<TokenFlowRecord>, purpose: &str) -> TokenStatus {
        let Some(record) = record.filter(|record| record.purpose == purpose) else {
            return TokenStatus::Invalid;
        };
        if record.consumed_at.is_some() {
            return TokenStatus::Consumed;
        }
        if record.expires_at <= self.clock.now() {
            return TokenStatus::Expired;
        }
        TokenStatus::Valid(ResolvedToken {
            subject: record.subject,
            data: record.data,
        })
    }
}

/// An in-memory [`TokenFlowStore`] for development and tests. Nothing is
/// reclaimed: consumed records stay so they read as consumed. A database
/// store should purge records that are both expired and consumed.
#[derive(Debug, Default)]
pub struct MemoryTokenFlowStore {
    records: Mutex<HashMap<String, TokenFlowRecord>>,
}

impl MemoryTokenFlowStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    fn records(&self) -> std::sync::MutexGuard<'_, HashMap<String, TokenFlowRecord>> {
        self.records.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn delete_pending(records: &mut HashMap<String, TokenFlowRecord>, purpose: &str, subject: &str) {
    records.retain(|_, record| {
        record.purpose != purpose || record.subject != subject || record.consumed_at.is_some()
    });
}

#[async_trait]
impl TokenFlowStore for MemoryTokenFlowStore {
    async fn save(&self, record: TokenFlowRecord) -> Result<(), IdentityError> {
        self.records().insert(record.token_hash.clone(), record);
        Ok(())
    }

    async fn get(&self, token_hash: &str) -> Result<Option<TokenFlowRecord>, IdentityError> {
        Ok(self.records().get(token_hash).cloned())
    }

    async fn mark_consumed(
        &self,
        token_hash: &str,
        consumed_at: SystemTime,
    ) -> Result<bool, IdentityError> {
        let mut records = self.records();
        match records.get_mut(token_hash) {
            Some(record) if record.consumed_at.is_none() => {
                record.consumed_at = Some(consumed_at);
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    async fn delete_by_subject(&self, purpose: &str, subject: &str) -> Result<(), IdentityError> {
        delete_pending(&mut self.records(), purpose, subject);
        Ok(())
    }

    async fn replace_pending(&self, record: TokenFlowRecord) -> Result<(), IdentityError> {
        let mut records = self.records();
        delete_pending(&mut records, &record.purpose, &record.subject);
        records.insert(record.token_hash.clone(), record);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
