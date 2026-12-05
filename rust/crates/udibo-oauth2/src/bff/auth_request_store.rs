use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use serde_json::{Map, Value};

use super::cookie_session::{CookieStoreConfigError, cookie_keys, epoch_ms, from_epoch_ms};
use super::cookies::{CookieAttributes, CookieJar, CookieOptions, SameSite, resolve_cookie_name};
use crate::client::{
    AuthRequestRecord, AuthRequestStorage, MemoryAuthRequestStorage, RecordedMaxAge,
};
use crate::clock::{Clock, SystemClock};
use crate::crypto::{SealKey, seal, unseal};
use crate::error::{OAuth2Error, ServiceError};

/// The HKDF label [`EncryptedCookieAuthRequestStorage`] derives its key
/// under, the same as the TypeScript package's.
pub const AUTH_REQUEST_COOKIE_KEY_INFO: &str = "udibo:oauth2:bff:auth-request-cookie:v1";

/// How long a pending sign-in stays valid by default: 10 minutes, the
/// client's default too.
pub const DEFAULT_AUTH_REQUEST_COOKIE_TTL: Duration = Duration::from_secs(10 * 60);

/// How many pending sign-ins the cookie carries by default.
pub const DEFAULT_MAX_PENDING: usize = 3;

const BASE_NAME: &str = "oauth2_auth_request";
// RFC 6265 §6.1 only guarantees 4096 bytes per cookie, attributes included.
const MAX_COOKIE_NAME_VALUE_BYTES: usize = 3900;
const CONSEQUENCE: &str = "the pending request would be lost and every callback would fail \
                           with an unknown state parameter";

/// Resolves the [`AuthRequestStorage`] for one request.
///
/// The BFF takes one of these rather than a storage because a cookie-backed
/// storage reads and writes through the request's [`CookieJar`]. Use
/// [`EncryptedCookieAuthRequestStorage`] when requests can reach more than
/// one instance, [`MemoryAuthRequestStorageFactory`] for one process, or
/// implement it over storage every instance shares. A storage that needs no
/// request, as an `Arc<dyn AuthRequestStorage>`, is a factory as it is.
///
/// Which one you pick is a reliability decision, not a security one: the
/// BFF also binds each `state` to the browser that started the sign-in, in
/// a cookie of its own, whichever storage holds the record.
pub trait AuthRequestStorageFactory: Send + Sync {
    /// The storage bound to the request whose cookies are `cookies`.
    fn for_request(&self, cookies: &Arc<CookieJar>) -> Arc<dyn AuthRequestStorage>;
}

impl AuthRequestStorageFactory for Arc<dyn AuthRequestStorage> {
    fn for_request(&self, _cookies: &Arc<CookieJar>) -> Arc<dyn AuthRequestStorage> {
        Arc::clone(self)
    }
}

/// An in-process [`AuthRequestStorageFactory`]: every request shares one
/// [`MemoryAuthRequestStorage`], so a sign-in completes only on the process
/// that started it.
///
/// For one long-lived process, tests and local development. A deployment
/// that can serve the login and the callback from different instances fails
/// sign-in with it, intermittently, with an unknown `state`; use
/// [`EncryptedCookieAuthRequestStorage`] or a factory over shared storage
/// there.
#[derive(Clone, Debug, Default)]
pub struct MemoryAuthRequestStorageFactory {
    storage: Arc<MemoryAuthRequestStorage>,
}

impl MemoryAuthRequestStorageFactory {
    /// A factory over a fresh [`MemoryAuthRequestStorage`] with its defaults:
    /// records expire after 10 minutes and at most 1000 are held.
    pub fn new() -> Self {
        Self::default()
    }

    /// A factory over `storage`, configured as you need.
    pub fn with_storage(storage: MemoryAuthRequestStorage) -> Self {
        Self {
            storage: Arc::new(storage),
        }
    }
}

impl AuthRequestStorageFactory for MemoryAuthRequestStorageFactory {
    fn for_request(&self, _cookies: &Arc<CookieJar>) -> Arc<dyn AuthRequestStorage> {
        self.storage.clone()
    }
}

/// A stateless [`AuthRequestStorageFactory`]: the pending sign-ins ride in
/// a cookie sealed with AES-256-GCM under a key derived from a server-held
/// secret, so the login and the callback need not reach the same instance.
///
/// - Give each app its own secret and set a key context, such as its client
///   id or origin, so a pending sign-in sealed by another app does not open
///   here. One secret shared with [`EncryptedCookieSessionStore`] opens
///   neither store's cookies in the other: each derives its key under its
///   own label.
/// - The cookie carries up to three pending sign-ins (`max_pending`), so a
///   sign-in started in another tab does not evict this one; the oldest are
///   dropped beyond that, or when the cookie would pass what browsers store.
///   The sign-in being started is never the one dropped.
/// - `take` removes the record from the cookie it writes back, but is not
///   atomic: an older copy of the cookie still opens until its time to live
///   passes. A replayed callback is bounded by the authorization server's
///   single-use code and PKCE; register it with the contract suite as a
///   storage without atomic take.
///
/// Cookies interoperate with the TypeScript package's
/// `EncryptedCookieAuthRequestStorage` given the same secret and key
/// context.
///
/// [`EncryptedCookieSessionStore`]: super::EncryptedCookieSessionStore
///
/// ```
/// use udibo_oauth2::bff::EncryptedCookieAuthRequestStorage;
///
/// let storage = EncryptedCookieAuthRequestStorage::builder(b"a-32-byte-or-longer-random-secret!".to_vec())
///     .key_context("https://app.example")
///     .build()
///     .unwrap();
/// # let _ = storage;
/// ```
#[derive(Clone)]
pub struct EncryptedCookieAuthRequestStorage {
    config: Arc<Config>,
}

struct Config {
    key: SealKey,
    name: String,
    attributes: CookieAttributes,
    ttl: Duration,
    max_pending: usize,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for EncryptedCookieAuthRequestStorage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedCookieAuthRequestStorage")
            .field("name", &self.config.name)
            .field("ttl", &self.config.ttl)
            .field("max_pending", &self.config.max_pending)
            .finish_non_exhaustive()
    }
}

/// Builds an [`EncryptedCookieAuthRequestStorage`].
#[derive(Clone)]
pub struct EncryptedCookieAuthRequestStorageBuilder {
    secret: Vec<u8>,
    key_context: Option<String>,
    cookie: CookieOptions,
    ttl: Duration,
    max_pending: usize,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for EncryptedCookieAuthRequestStorageBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedCookieAuthRequestStorageBuilder")
            .field("key_context", &self.key_context)
            .field("cookie", &self.cookie)
            .field("ttl", &self.ttl)
            .field("max_pending", &self.max_pending)
            .finish_non_exhaustive()
    }
}

impl EncryptedCookieAuthRequestStorage {
    /// A builder sealing under `secret`, at least 16 bytes; 32 random bytes
    /// are recommended. Every instance of the app takes the same secret.
    pub fn builder(secret: impl Into<Vec<u8>>) -> EncryptedCookieAuthRequestStorageBuilder {
        EncryptedCookieAuthRequestStorageBuilder {
            secret: secret.into(),
            key_context: None,
            cookie: CookieOptions::default(),
            ttl: DEFAULT_AUTH_REQUEST_COOKIE_TTL,
            max_pending: DEFAULT_MAX_PENDING,
            clock: Arc::new(SystemClock),
        }
    }

    /// The cookie's name: `__Host-oauth2_auth_request` when its attributes
    /// allow the prefix, else `oauth2_auth_request`, unless one was set.
    pub fn cookie_name(&self) -> &str {
        &self.config.name
    }
}

impl EncryptedCookieAuthRequestStorageBuilder {
    /// Binds the key to `context`, a value unique to this app such as its
    /// client id or origin. Recommended. Setting, changing or removing it
    /// fails every sign-in in flight with an unknown `state`.
    #[must_use]
    pub fn key_context(mut self, context: impl Into<String>) -> Self {
        self.key_context = Some(context.into());
        self
    }

    /// Sets the cookie's attributes. `same_site` defaults to `Lax`, the
    /// strictest that survives the identity provider's redirect back.
    #[must_use]
    pub fn cookie(mut self, cookie: CookieOptions) -> Self {
        self.cookie = cookie;
        self
    }

    /// Sets how long a pending sign-in stays valid, also the cookie's
    /// `Max-Age`; 10 minutes by default.
    #[must_use]
    pub fn ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }

    /// Sets how many pending sign-ins the cookie carries; 3 by default.
    #[must_use]
    pub fn max_pending(mut self, max_pending: usize) -> Self {
        self.max_pending = max_pending;
        self
    }

    /// Sets the time source for record expiry.
    #[must_use]
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Validates the cookie and derives the key.
    ///
    /// # Errors
    ///
    /// A [`CookieStoreConfigError`] for a secret under 16 bytes, an empty or
    /// overlong key context, a zero time to live or `max_pending`, or
    /// cookie attributes no browser accepts, such as a `__Host-` name with
    /// `secure` off or `SameSite=None` without `Secure`.
    pub fn build(self) -> Result<EncryptedCookieAuthRequestStorage, CookieStoreConfigError> {
        if self.ttl.is_zero() {
            return Err(CookieStoreConfigError::ZeroTtl);
        }
        if self.max_pending == 0 {
            return Err(CookieStoreConfigError::ZeroMaxPending);
        }
        let attributes = CookieAttributes::resolve(&self.cookie, SameSite::Lax);
        let name = resolve_cookie_name(&self.cookie, &attributes, BASE_NAME, CONSEQUENCE)?;
        let key = cookie_keys(
            &[self.secret],
            AUTH_REQUEST_COOKIE_KEY_INFO,
            self.key_context.as_deref(),
        )?
        .into_iter()
        .next()
        .ok_or(CookieStoreConfigError::NoSecret)?;
        Ok(EncryptedCookieAuthRequestStorage {
            config: Arc::new(Config {
                key,
                name,
                attributes,
                ttl: self.ttl,
                max_pending: self.max_pending,
                clock: self.clock,
            }),
        })
    }
}

impl AuthRequestStorageFactory for EncryptedCookieAuthRequestStorage {
    fn for_request(&self, cookies: &Arc<CookieJar>) -> Arc<dyn AuthRequestStorage> {
        Arc::new(CookieAuthRequests {
            config: self.config.clone(),
            cookies: cookies.clone(),
        })
    }
}

struct CookieAuthRequests {
    config: Arc<Config>,
    cookies: Arc<CookieJar>,
}

type Pending = Vec<(String, AuthRequestRecord)>;

impl CookieAuthRequests {
    fn read(&self) -> Pending {
        let config = &self.config;
        let Some(value) = self.cookies.get(&config.name) else {
            return Vec::new();
        };
        let Some(json) = unseal(&config.key, &value).map(zeroize::Zeroizing::new) else {
            return Vec::new();
        };
        let Ok(Value::Object(pending)) = serde_json::from_slice::<Value>(&json) else {
            return Vec::new();
        };
        let cutoff = config.clock.now().checked_sub(config.ttl);
        pending
            .iter()
            .filter_map(|(state, value)| {
                let record = record_from_json(value)?;
                cutoff
                    .is_none_or(|cutoff| record.created_at > cutoff)
                    .then(|| (state.clone(), record))
            })
            .collect()
    }

    fn write(&self, mut pending: Pending, keep: Option<&str>) -> Result<(), OAuth2Error> {
        let config = &self.config;
        pending.sort_by(|(state_a, a), (state_b, b)| {
            let kept = |state: &str| keep == Some(state);
            kept(state_b)
                .cmp(&kept(state_a))
                .then(b.created_at.cmp(&a.created_at))
        });
        pending.truncate(config.max_pending);
        if pending.is_empty() {
            self.cookies.delete(&config.name, &config.attributes);
            return Ok(());
        }
        let mut sealed = self.seal(&pending)?;
        while pending.len() > 1
            && config.name.len() + 1 + sealed.len() > MAX_COOKIE_NAME_VALUE_BYTES
        {
            pending.pop();
            sealed = self.seal(&pending)?;
        }
        self.cookies
            .set(&config.name, &sealed, &config.attributes, Some(config.ttl));
        Ok(())
    }

    fn seal(&self, pending: &Pending) -> Result<String, OAuth2Error> {
        let object: Map<String, Value> = pending
            .iter()
            .map(|(state, record)| (state.clone(), record_to_json(record)))
            .collect();
        let json = zeroize::Zeroizing::new(
            serde_json::to_vec(&Value::Object(object)).map_err(OAuth2Error::unexpected)?,
        );
        Ok(seal(&self.config.key, &json))
    }
}

#[async_trait]
impl AuthRequestStorage for CookieAuthRequests {
    async fn get(&self, state: &str) -> Result<Option<AuthRequestRecord>, ServiceError> {
        Ok(self
            .read()
            .into_iter()
            .find_map(|(key, record)| (key == state).then_some(record)))
    }

    async fn set(&self, state: &str, value: AuthRequestRecord) -> Result<(), ServiceError> {
        let mut pending = self.read();
        match pending.iter_mut().find(|(key, _)| key == state) {
            Some((_, record)) => *record = value,
            None => pending.push((state.to_owned(), value)),
        }
        Ok(self.write(pending, Some(state))?)
    }

    async fn take(&self, state: &str) -> Result<Option<AuthRequestRecord>, ServiceError> {
        let mut pending = self.read();
        let Some(index) = pending.iter().position(|(key, _)| key == state) else {
            return Ok(None);
        };
        let (_, record) = pending.remove(index);
        self.write(pending, None)?;
        Ok(Some(record))
    }

    async fn delete(&self, state: &str) -> Result<(), ServiceError> {
        let mut pending = self.read();
        pending.retain(|(key, _)| key != state);
        Ok(self.write(pending, None)?)
    }

    async fn clear(&self) -> Result<(), ServiceError> {
        self.cookies
            .delete(&self.config.name, &self.config.attributes);
        Ok(())
    }
}

/// The record as the TypeScript package seals it: camelCase members,
/// `createdAt` in epoch milliseconds, `maxAge` `null` when the request
/// carried none.
pub(crate) fn record_to_json(record: &AuthRequestRecord) -> Value {
    let mut object = Map::new();
    object.insert(
        "codeVerifier".into(),
        record.code_verifier.expose_secret().into(),
    );
    if let Some(return_to) = &record.return_to {
        object.insert("returnTo".into(), return_to.as_str().into());
    }
    if let Some(scope) = &record.scope {
        object.insert("scope".into(), scope.as_str().into());
    }
    match record.max_age {
        RecordedMaxAge::NotRecorded => {}
        RecordedMaxAge::NotRequested => {
            object.insert("maxAge".into(), Value::Null);
        }
        RecordedMaxAge::Seconds(seconds) => {
            object.insert("maxAge".into(), Value::from(seconds));
        }
    }
    if let Some(forwarded) = record.scope_forwarded {
        object.insert("scopeForwarded".into(), forwarded.into());
    }
    if let Some(replaces) = &record.replaces_session {
        object.insert("replacesSession".into(), replaces.expose_secret().into());
    }
    object.insert("createdAt".into(), epoch_ms(record.created_at));
    Value::Object(object)
}

/// Reads a sealed record; `None` for any member of the wrong type.
pub(crate) fn record_from_json(value: &Value) -> Option<AuthRequestRecord> {
    let object = value.as_object()?;
    let optional_string = |key: &str| match object.get(key) {
        None | Some(Value::Null) => Some(None),
        Some(Value::String(text)) => Some(Some(text.clone())),
        Some(_) => None,
    };
    let code_verifier = object.get("codeVerifier")?.as_str()?;
    let created_at: SystemTime = from_epoch_ms(object.get("createdAt")?)?;
    let mut record = AuthRequestRecord::new(code_verifier, created_at);
    record.return_to = optional_string("returnTo")?;
    record.scope = optional_string("scope")?;
    record.replaces_session = optional_string("replacesSession")?.map(Into::into);
    record.max_age = match object.get("maxAge") {
        None => RecordedMaxAge::NotRecorded,
        Some(Value::Null) => RecordedMaxAge::NotRequested,
        Some(number) => RecordedMaxAge::Seconds(whole_seconds(number)?),
    };
    record.scope_forwarded = match object.get("scopeForwarded") {
        None | Some(Value::Null) => None,
        Some(Value::Bool(forwarded)) => Some(*forwarded),
        Some(_) => return None,
    };
    Some(record)
}

fn whole_seconds(value: &Value) -> Option<u64> {
    if let Some(seconds) = value.as_u64() {
        return Some(seconds);
    }
    let float = value.as_f64()?;
    (float >= 0.0 && float.fract() == 0.0 && float <= 9_007_199_254_740_991.0)
        .then(|| format!("{float:.0}").parse().ok())
        .flatten()
}

#[cfg(test)]
mod tests;
