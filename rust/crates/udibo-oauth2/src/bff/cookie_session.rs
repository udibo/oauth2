use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use serde_json::{Map, Number, Value};

use super::cookies::CookieConfigError;
use super::session_store::{DEFAULT_SESSION_MAX_AGE, SessionData, SessionStore};
use crate::client::TokenBundle;
use crate::clock::{Clock, SystemClock};
use crate::crypto::{SealKey, derive_seal_key, seal, unseal};
use crate::error::{OAuth2Error, ServiceError};
use crate::models::TokenType;
use crate::secret::SecretString;

/// The HKDF `info` label of [`EncryptedCookieSessionStore`]'s key, shared
/// with the TypeScript package so either language opens the other's
/// cookies under the same secret and key context.
pub const SESSION_COOKIE_KEY_INFO: &str = "udibo:oauth2:bff:session-cookie:v1";

const MIN_SECRET_BYTES: usize = 16;
const MAX_HKDF_INFO_BYTES: usize = 1024;

/// A cookie store's configuration was refused when it was built.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CookieStoreConfigError {
    /// No secret was given.
    NoSecret,
    /// A secret is shorter than 16 bytes.
    ShortSecret,
    /// The key context is empty, which binds the key to nothing.
    EmptyKeyContext,
    /// The key context is too long for the key derivation.
    LongKeyContext {
        /// The most UTF-8 bytes that fit.
        max_bytes: usize,
    },
    /// The maximum age is zero.
    ZeroMaxAge,
    /// The pending-request time to live is zero.
    ZeroTtl,
    /// The most pending requests a cookie carries is zero.
    ZeroMaxPending,
    /// The cookie attributes are ones no browser accepts.
    Cookie(CookieConfigError),
}

impl From<CookieConfigError> for CookieStoreConfigError {
    fn from(error: CookieConfigError) -> Self {
        Self::Cookie(error)
    }
}

impl fmt::Display for CookieStoreConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSecret => f.write_str("secret must not be an empty list"),
            Self::ShortSecret => {
                f.write_str("secret must be at least 16 bytes; 32+ bytes of entropy is recommended")
            }
            Self::EmptyKeyContext => f.write_str(
                "key context must not be empty: pass a value unique to this app or \
                 deployment, such as its client id or origin, or leave it unset",
            ),
            Self::LongKeyContext { max_bytes } => {
                write!(f, "key context is too long: at most {max_bytes} bytes fit")
            }
            Self::ZeroMaxAge => f.write_str(
                "max age must be longer than zero: a cookie nobody can revoke has to \
                 expire on its own",
            ),
            Self::ZeroTtl => f.write_str(
                "ttl must be longer than zero: a pending sign-in has to outlive the \
                 redirect to the identity provider",
            ),
            Self::ZeroMaxPending => f.write_str("max pending must be at least 1"),
            Self::Cookie(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for CookieStoreConfigError {}

pub(crate) fn cookie_keys(
    secrets: &[Vec<u8>],
    info: &str,
    key_context: Option<&str>,
) -> Result<Vec<SealKey>, CookieStoreConfigError> {
    if secrets.is_empty() {
        return Err(CookieStoreConfigError::NoSecret);
    }
    let label = match key_context {
        None => info.to_owned(),
        Some("") => return Err(CookieStoreConfigError::EmptyKeyContext),
        Some(context) => {
            let max_bytes = MAX_HKDF_INFO_BYTES - info.len() - ":context:".len();
            if context.len() > max_bytes {
                return Err(CookieStoreConfigError::LongKeyContext { max_bytes });
            }
            format!("{info}:context:{context}")
        }
    };
    secrets
        .iter()
        .map(|secret| {
            if secret.len() < MIN_SECRET_BYTES {
                return Err(CookieStoreConfigError::ShortSecret);
            }
            Ok(derive_seal_key(secret, &label))
        })
        .collect()
}

const MAX_SEALED_SESSION_WITH_ID_TOKEN: usize = 3800;

/// A stateless [`SessionStore`]: the cookie value is the session itself,
/// sealed with AES-256-GCM under a key derived from a server-held secret.
///
/// - Give each app its own secret of 32+ random bytes, and set a key
///   context such as its client id or origin: with one secret and no
///   context, a cookie copied from one app opens in another.
/// - `read` answers `None` for a tampered, malformed or foreign cookie, and
///   for one sealed longer ago than the maximum age (14 days by default).
///   `update` reseals with a fresh stamp, so the age is an inactivity window
///   for a session the BFF keeps refreshing.
/// - `destroy` does nothing on the server: the BFF clears the cookie, and
///   a captured copy keeps working until the maximum age passes. Choose a
///   stateful store for real revocation.
/// - Rotate the secret by listing the new one first: cookies seal under the
///   first and open under any.
/// - The ID token is kept while the cookie value stays within 3,800
///   characters. Past that, such as with an ML-DSA ID token, the session
///   keeps its claims, `sub` and `iss` but not the ID token, so it still
///   fits. Sign-out from such a session sends no `id_token_hint`, and a
///   refreshed ID token is checked against the kept `sub` and `iss`.
/// - The whole session must fit one cookie (the BFF refuses past 3900
///   bytes). An ML-DSA access token does not fit; issue this client opaque
///   access tokens, or use a stateful store.
///
/// Cookies interoperate with the TypeScript package's
/// `EncryptedCookieSessionStore` given the same secrets and key context.
///
/// ```
/// use udibo_oauth2::bff::EncryptedCookieSessionStore;
///
/// let store = EncryptedCookieSessionStore::builder(b"a-32-byte-or-longer-random-secret!".to_vec())
///     .key_context("https://app.example")
///     .build()
///     .unwrap();
/// # let _ = store;
/// ```
#[derive(Clone)]
pub struct EncryptedCookieSessionStore {
    keys: Arc<[SealKey]>,
    max_age: Duration,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for EncryptedCookieSessionStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedCookieSessionStore")
            .field("keys", &self.keys.len())
            .field("max_age", &self.max_age)
            .finish_non_exhaustive()
    }
}

/// Builds an [`EncryptedCookieSessionStore`].
#[derive(Clone)]
pub struct EncryptedCookieSessionStoreBuilder {
    secrets: Vec<Vec<u8>>,
    key_context: Option<String>,
    max_age: Duration,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for EncryptedCookieSessionStoreBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedCookieSessionStoreBuilder")
            .field("secrets", &self.secrets.len())
            .field("key_context", &self.key_context)
            .field("max_age", &self.max_age)
            .finish_non_exhaustive()
    }
}

impl EncryptedCookieSessionStore {
    /// A builder sealing under `secret`.
    pub fn builder(secret: impl Into<Vec<u8>>) -> EncryptedCookieSessionStoreBuilder {
        EncryptedCookieSessionStoreBuilder {
            secrets: vec![secret.into()],
            key_context: None,
            max_age: DEFAULT_SESSION_MAX_AGE,
            clock: Arc::new(SystemClock),
        }
    }
}

impl EncryptedCookieSessionStoreBuilder {
    /// Adds an older secret that cookies still open under, for rotation.
    /// Drop it once the maximum age has passed since the new secret went
    /// live.
    #[must_use]
    pub fn previous_secret(mut self, secret: impl Into<Vec<u8>>) -> Self {
        self.secrets.push(secret.into());
        self
    }

    /// Binds every key to `context`, a value unique to this app such as its
    /// client id or origin. Setting, changing or removing it signs out every
    /// session sealed before.
    #[must_use]
    pub fn key_context(mut self, context: impl Into<String>) -> Self {
        self.key_context = Some(context.into());
        self
    }

    /// Sets the maximum age of a sealed cookie; 14 days by default. Set the
    /// BFF's session age to match.
    #[must_use]
    pub fn max_age(mut self, max_age: Duration) -> Self {
        self.max_age = max_age;
        self
    }

    /// Sets the time source for the sealed session's age.
    #[must_use]
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Derives the keys.
    ///
    /// # Errors
    ///
    /// A [`CookieStoreConfigError`] for a secret under 16 bytes, an empty or
    /// overlong key context, or a zero maximum age.
    pub fn build(self) -> Result<EncryptedCookieSessionStore, CookieStoreConfigError> {
        if self.max_age.is_zero() {
            return Err(CookieStoreConfigError::ZeroMaxAge);
        }
        let keys = cookie_keys(
            &self.secrets,
            SESSION_COOKIE_KEY_INFO,
            self.key_context.as_deref(),
        )?;
        Ok(EncryptedCookieSessionStore {
            keys: keys.into(),
            max_age: self.max_age,
            clock: self.clock,
        })
    }
}

pub(crate) fn epoch_ms(time: SystemTime) -> Value {
    let ms = match time.duration_since(UNIX_EPOCH) {
        Ok(since) => i64::try_from(since.as_millis()).unwrap_or(i64::MAX),
        Err(before) => i64::try_from(before.duration().as_millis()).map_or(i64::MIN, |ms| -ms),
    };
    Value::Number(Number::from(ms))
}

pub(crate) fn from_epoch_ms(value: &Value) -> Option<SystemTime> {
    let number = value.as_number()?;
    let ms = match number.as_i64() {
        Some(ms) => ms,
        None => {
            let float = number.as_f64()?;
            if float.fract() != 0.0
                || !(-9.007_199_254_740_991e15..=9.007_199_254_740_991e15).contains(&float)
            {
                return None;
            }
            #[allow(clippy::cast_possible_truncation, reason = "whole and within 2^53")]
            {
                float as i64
            }
        }
    };
    let offset = Duration::from_millis(ms.unsigned_abs());
    if ms >= 0 {
        UNIX_EPOCH.checked_add(offset)
    } else {
        UNIX_EPOCH.checked_sub(offset)
    }
}

pub(crate) fn session_to_json(data: &SessionData) -> Value {
    let mut tokens = Map::new();
    tokens.insert(
        "accessToken".into(),
        data.tokens.access_token.expose_secret().into(),
    );
    if let Some(expires_at) = data.tokens.access_token_expires_at {
        tokens.insert("accessTokenExpiresAt".into(), epoch_ms(expires_at));
    }
    if let Some(scope) = &data.tokens.scope {
        tokens.insert("scope".into(), scope.as_str().into());
    }
    let token_type = match data.tokens.token_type {
        TokenType::Bearer => "Bearer",
        TokenType::DPoP => "DPoP",
    };
    tokens.insert("tokenType".into(), token_type.into());
    if let Some(id_token) = &data.tokens.id_token {
        tokens.insert("idToken".into(), id_token.expose_secret().into());
    }
    let mut session = Map::new();
    session.insert("tokens".into(), Value::Object(tokens));
    if let Some(refresh_token) = &data.refresh_token {
        session.insert("refreshToken".into(), refresh_token.expose_secret().into());
    }
    if let Some(user) = &data.user {
        session.insert("user".into(), Value::Object(user.clone()));
    }
    if let Some(sid) = &data.sid {
        session.insert("sid".into(), sid.expose_secret().into());
    }
    if let Some(sub) = &data.sub {
        session.insert("sub".into(), sub.as_str().into());
    }
    if let Some(iss) = &data.iss {
        session.insert("iss".into(), iss.as_str().into());
    }
    session.insert("createdAt".into(), epoch_ms(data.created_at));
    session.insert("updatedAt".into(), epoch_ms(data.updated_at));
    Value::Object(session)
}

pub(crate) fn optional_string(object: &Map<String, Value>, key: &str) -> Option<Option<String>> {
    match object.get(key) {
        None | Some(Value::Null) => Some(None),
        Some(Value::String(value)) => Some(Some(value.clone())),
        Some(_) => None,
    }
}

pub(crate) fn session_from_json(value: &Value) -> Option<SessionData> {
    let session = value.as_object()?;
    let tokens = session.get("tokens")?.as_object()?;
    let mut bundle = TokenBundle::new(tokens.get("accessToken")?.as_str()?);
    bundle.access_token_expires_at = match tokens.get("accessTokenExpiresAt") {
        None | Some(Value::Null) => None,
        Some(value) => Some(from_epoch_ms(value)?),
    };
    bundle.scope = optional_string(tokens, "scope")?;
    bundle.token_type = match tokens.get("tokenType")?.as_str()? {
        "Bearer" => TokenType::Bearer,
        "DPoP" => TokenType::DPoP,
        _ => return None,
    };
    bundle.id_token = optional_string(tokens, "idToken")?.map(SecretString::from);
    let mut data = SessionData::new(bundle, from_epoch_ms(session.get("createdAt")?)?);
    data.updated_at = from_epoch_ms(session.get("updatedAt")?)?;
    data.refresh_token = optional_string(session, "refreshToken")?.map(SecretString::from);
    data.user = match session.get("user") {
        None | Some(Value::Null) => None,
        Some(Value::Object(user)) => Some(user.clone()),
        Some(_) => return None,
    };
    data.sid = optional_string(session, "sid")?.map(SecretString::from);
    data.sub = optional_string(session, "sub")?;
    data.iss = optional_string(session, "iss")?;
    Some(data)
}

impl EncryptedCookieSessionStore {
    fn seal(&self, data: &SessionData) -> Result<String, OAuth2Error> {
        let issued_at = epoch_ms(self.clock.now());
        let sealed = self.seal_at(&issued_at, data)?;
        if data.tokens.id_token.is_none() || sealed.len() <= MAX_SEALED_SESSION_WITH_ID_TOKEN {
            return Ok(sealed);
        }
        let mut kept = data.clone();
        kept.tokens.id_token = None;
        self.seal_at(&issued_at, &kept)
    }

    fn seal_at(&self, issued_at: &Value, data: &SessionData) -> Result<String, OAuth2Error> {
        let mut sealed = Map::new();
        sealed.insert("issuedAt".into(), issued_at.clone());
        sealed.insert("data".into(), session_to_json(data));
        let json = zeroize::Zeroizing::new(
            serde_json::to_vec(&Value::Object(sealed)).map_err(OAuth2Error::unexpected)?,
        );
        let key = self
            .keys
            .first()
            .ok_or_else(|| OAuth2Error::unexpected(CookieStoreConfigError::NoSecret))?;
        Ok(seal(key, &json))
    }

    fn open(&self, cookie_value: &str) -> Option<SessionData> {
        let json =
            zeroize::Zeroizing::new(self.keys.iter().find_map(|key| unseal(key, cookie_value))?);
        let sealed: Value = serde_json::from_slice(&json).ok()?;
        let issued_at = from_epoch_ms(sealed.get("issuedAt")?)?;
        let data = sealed.get("data").filter(|data| data.is_object())?;
        let age = self
            .clock
            .now()
            .duration_since(issued_at)
            .unwrap_or(Duration::ZERO);
        if age > self.max_age {
            return None;
        }
        session_from_json(data)
    }
}

#[async_trait]
impl SessionStore for EncryptedCookieSessionStore {
    async fn create(&self, data: SessionData) -> Result<String, ServiceError> {
        Ok(self.seal(&data)?)
    }

    async fn read(&self, cookie_value: &str) -> Result<Option<SessionData>, ServiceError> {
        Ok(self.open(cookie_value))
    }

    async fn update(&self, _cookie_value: &str, data: SessionData) -> Result<String, ServiceError> {
        Ok(self.seal(&data)?)
    }

    async fn destroy(&self, _cookie_value: &str) -> Result<(), ServiceError> {
        Ok(())
    }

    fn keeps_session_in_cookie(&self) -> bool {
        true
    }

    fn max_age(&self) -> Option<Duration> {
        Some(self.max_age)
    }
}

#[cfg(test)]
mod tests;
