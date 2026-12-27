//! DPoP (RFC 9449): proof validation and the replay store a proof's `jti` is
//! spent in, shared by the token endpoint and resource servers.
//!
//! [`verify_dpop_proof`] checks a request's `DPoP` header against the
//! request it arrived with and spends the proof in a [`DpopReplayStore`].

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use http::Method;
use http::header::{HeaderMap, HeaderName, HeaderValue};
use serde_json::{Map, Value};
use url::Url;

use crate::OAuth2Types;
use crate::clock::{Clock, SystemClock};
use crate::crypto::{
    Active, Jwk, Provider, SignatureAlgorithm, base64url_decode_canonical, base64url_encode,
    jwk_thumbprint, sha256,
};
use crate::error::{ErrorCode, OAuth2Error, ServiceError};

#[cfg(test)]
pub(crate) mod tests;

/// The only proof signing algorithm this crate accepts, as metadata's
/// `dpop_signing_alg_values_supported` lists it.
pub const DPOP_SIGNING_ALGORITHMS: [&str; 1] = ["ES256"];

/// How old a proof's `iat` may be by default.
pub const DEFAULT_DPOP_MAX_AGE: Duration = Duration::from_secs(60);

/// How far in the future a proof's `iat` may be by default.
pub const DEFAULT_DPOP_MAX_FUTURE: Duration = Duration::from_secs(5);

/// The response header a fresh server nonce is sent in.
pub const DPOP_NONCE: HeaderName = HeaderName::from_static("dpop-nonce");

const DPOP: HeaderName = HeaderName::from_static("dpop");
const MAX_PROOF_BYTES: usize = 8 * 1024;
const MAX_JTI_LENGTH: usize = 256;
const REPLAY_RECORD_SLACK: Duration = Duration::from_secs(60);
const PRUNE_INTERVAL: Duration = Duration::from_secs(1);
const PRIVATE_JWK_MEMBERS: [&str; 7] = ["d", "p", "q", "dp", "dq", "qi", "k"];

/// Spends each DPoP proof once (RFC 9449 §11.1).
///
/// `spend` must be atomic: of concurrent calls with one key, exactly one
/// returns `true`, and every later call returns `false` until `expires_at`
/// has passed. `run_dpop_replay_store_contract_tests!` in
/// `udibo-oauth2-testing` checks an implementation.
///
/// # Errors
///
/// A [`ServiceError`] when the store fails; `?` converts any error into one.
#[async_trait]
pub trait DpopReplayStore: Send + Sync {
    /// Records `key` as spent until `expires_at`; `false` when it already was.
    async fn spend(&self, key: &str, expires_at: SystemTime) -> Result<bool, ServiceError>;
}

#[async_trait]
impl<S: DpopReplayStore + ?Sized> DpopReplayStore for Arc<S> {
    async fn spend(&self, key: &str, expires_at: SystemTime) -> Result<bool, ServiceError> {
        (**self).spend(key, expires_at).await
    }
}

/// An in-process [`DpopReplayStore`].
///
/// It is per process: behind a load balancer each instance keeps its own
/// record, so a proof replayed to another instance inside the acceptance
/// window is accepted there. Give a multi-instance deployment a shared store.
pub struct MemoryDpopReplayStore {
    clock: Arc<dyn Clock>,
    state: Mutex<ReplayState>,
}

struct ReplayState {
    spent: HashMap<String, SystemTime>,
    next_prune: SystemTime,
}

impl MemoryDpopReplayStore {
    /// An empty store on the system clock.
    #[must_use]
    pub fn new() -> Self {
        Self {
            clock: Arc::new(SystemClock),
            state: Mutex::new(ReplayState {
                spent: HashMap::new(),
                next_prune: SystemTime::UNIX_EPOCH,
            }),
        }
    }

    /// Uses `clock` to decide when spent keys expire.
    #[must_use]
    pub fn with_clock(mut self, clock: impl Clock + 'static) -> Self {
        self.clock = Arc::new(clock);
        self
    }
}

impl Default for MemoryDpopReplayStore {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for MemoryDpopReplayStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MemoryDpopReplayStore")
            .field("clock", &self.clock)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl DpopReplayStore for MemoryDpopReplayStore {
    async fn spend(&self, key: &str, expires_at: SystemTime) -> Result<bool, ServiceError> {
        let now = self.clock.now();
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if now >= state.next_prune {
            state.next_prune = now + PRUNE_INTERVAL;
            state.spent.retain(|_, until| *until > now);
        }
        if state.spent.get(key).is_some_and(|until| *until > now) {
            return Ok(false);
        }
        state.spent.insert(key.to_owned(), expires_at);
        Ok(true)
    }
}

/// Server-provided DPoP nonces (RFC 9449 §8).
///
/// While a nonce is required, a proof without a nonce `check` accepts is
/// answered with `use_dpop_nonce` and a fresh nonce from `issue` in the
/// `DPoP-Nonce` header. Issue and check nonces from shared state when several
/// instances serve one origin.
///
/// Errors convert like a store's ([`ServiceError`]):
/// return an [`OAuth2Error`] itself, as
/// `Err(error.into())`, to refuse with it. Any other error, including one that
/// wraps an `OAuth2Error`, is answered as `server_error` with nothing of it on
/// the wire.
#[async_trait]
pub trait DpopNonceOptions<T: OAuth2Types>: Send + Sync {
    /// The nonce a client should put in its next proof.
    async fn issue(&self) -> Result<String, ServiceError>;

    /// Whether `nonce` is one the server issued and still accepts.
    async fn check(&self, nonce: &str) -> Result<bool, ServiceError>;

    /// Whether proofs from `client` must carry a nonce. A resource server
    /// passes no client. Defaults to `true`.
    async fn required(&self, client: Option<&T::Client>) -> Result<bool, ServiceError> {
        let _ = client;
        Ok(true)
    }
}

/// How DPoP proofs are validated (RFC 9449 §4.3).
pub struct DpopOptions<T: OAuth2Types> {
    replay_store: Arc<dyn DpopReplayStore>,
    max_age: Duration,
    max_future: Duration,
    nonce: Option<Arc<dyn DpopNonceOptions<T>>>,
    clock: Option<Arc<dyn Clock>>,
}

impl<T: OAuth2Types> DpopOptions<T> {
    /// Spends proofs in `replay_store`, accepts an `iat` from
    /// [`DEFAULT_DPOP_MAX_AGE`] ago to [`DEFAULT_DPOP_MAX_FUTURE`] ahead, and
    /// asks for no nonces.
    #[must_use]
    pub fn new(replay_store: impl DpopReplayStore + 'static) -> Self {
        Self {
            replay_store: Arc::new(replay_store),
            max_age: DEFAULT_DPOP_MAX_AGE,
            max_future: DEFAULT_DPOP_MAX_FUTURE,
            nonce: None,
            clock: None,
        }
    }

    /// How old a proof's `iat` may be.
    #[must_use]
    pub fn with_max_age(mut self, max_age: Duration) -> Self {
        self.max_age = max_age;
        self
    }

    /// How far in the future a proof's `iat` may be.
    #[must_use]
    pub fn with_max_future(mut self, max_future: Duration) -> Self {
        self.max_future = max_future;
        self
    }

    /// Server-provided nonces.
    #[must_use]
    pub fn with_nonce(mut self, nonce: impl DpopNonceOptions<T> + 'static) -> Self {
        self.nonce = Some(Arc::new(nonce));
        self
    }

    /// The time source for the `iat` window. Without one, a server verifying
    /// the proof uses its own clock, and [`verify_dpop_proof`] the system
    /// clock.
    #[must_use]
    pub fn with_clock(mut self, clock: impl Clock + 'static) -> Self {
        self.clock = Some(Arc::new(clock));
        self
    }

    /// The configured nonces, if any.
    pub fn nonce(&self) -> Option<&dyn DpopNonceOptions<T>> {
        self.nonce.as_deref()
    }

    /// The configured clock, if any.
    pub fn clock(&self) -> Option<&dyn Clock> {
        self.clock.as_deref()
    }
}

impl<T: OAuth2Types> Clone for DpopOptions<T> {
    fn clone(&self) -> Self {
        Self {
            replay_store: Arc::clone(&self.replay_store),
            max_age: self.max_age,
            max_future: self.max_future,
            nonce: self.nonce.clone(),
            clock: self.clock.clone(),
        }
    }
}

impl<T: OAuth2Types> fmt::Debug for DpopOptions<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DpopOptions")
            .field("max_age", &self.max_age)
            .field("max_future", &self.max_future)
            .field("nonce", &self.nonce.is_some())
            .field("clock", &self.clock)
            .finish_non_exhaustive()
    }
}

/// What a proof is checked against by [`verify_dpop_proof`].
#[derive(Clone, Copy)]
pub struct DpopProofTarget<'a> {
    /// The request method the proof's `htm` must name.
    pub method: &'a Method,
    /// The request's public URI, from trusted configuration rather than the
    /// `Host` header. The proof's `htu` must name it, ignoring query and
    /// fragment.
    pub url: &'a Url,
    /// The access token presented with the proof, which `ath` must hash.
    pub access_token: Option<&'a str>,
    /// Whether the proof must carry a nonce from the configured
    /// [`DpopNonceOptions`].
    pub nonce_required: bool,
}

impl fmt::Debug for DpopProofTarget<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DpopProofTarget")
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

impl<'a> DpopProofTarget<'a> {
    /// A proof of a `method` request to `url`, with no access token and no
    /// nonce required.
    #[must_use]
    pub fn new(method: &'a Method, url: &'a Url) -> Self {
        Self {
            method,
            url,
            access_token: None,
            nonce_required: false,
        }
    }

    /// Requires `ath` to hash `access_token`.
    #[must_use]
    pub fn with_access_token(mut self, access_token: &'a str) -> Self {
        self.access_token = Some(access_token);
        self
    }

    /// Sets whether the proof must carry a server nonce.
    #[must_use]
    pub fn with_nonce_required(mut self, nonce_required: bool) -> Self {
        self.nonce_required = nonce_required;
        self
    }
}

/// A validated DPoP proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DpopProof {
    /// The RFC 7638 thumbprint of the proof key: a bound token's `cnf.jkt`.
    pub jkt: String,
    /// The proof's public key: `kty`, `crv`, `x` and `y`.
    pub jwk: Map<String, Value>,
}

/// Validates the request's `DPoP` header (RFC 9449 §4.3) and spends its `jti`.
///
/// Returns `None` when the request carries no proof. The proof must be a
/// single ES256 `dpop+jwt` JWS of at most 8 KiB whose header `jwk` is a
/// public P-256 key, signed by that key, naming `target`'s method and URI,
/// with an `iat` inside the configured window and a `jti` of at most 256
/// characters not spent before. Each proof stays spent for a minute past the
/// end of its acceptance window, so a replay at the window's edge is refused.
/// With `target.access_token`, its `ath` must be that token's base64url
/// SHA-256 hash.
///
/// # Errors
///
/// `invalid_dpop_proof` when the proof fails any check; `use_dpop_nonce`,
/// with a fresh nonce in its `DPoP-Nonce` header, when a required nonce is
/// missing or not current; any error the replay store or nonce options
/// return.
pub async fn verify_dpop_proof<T: OAuth2Types>(
    headers: &HeaderMap,
    target: &DpopProofTarget<'_>,
    options: &DpopOptions<T>,
) -> Result<Option<DpopProof>, OAuth2Error> {
    verify_with_clock(headers, target, options, &SystemClock).await
}

/// [`verify_dpop_proof`], using `fallback` when `options` names no clock.
pub(crate) async fn verify_with_clock<T: OAuth2Types>(
    headers: &HeaderMap,
    target: &DpopProofTarget<'_>,
    options: &DpopOptions<T>,
    fallback: &dyn Clock,
) -> Result<Option<DpopProof>, OAuth2Error> {
    let mut values = headers.get_all(DPOP).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(invalid("DPoP proof must be a single compact JWS"));
    }
    let proof = compact_jws(value)?;
    let header = decode_json(proof.header)?;
    let payload = decode_json(proof.payload)?;
    if header.get("typ").and_then(Value::as_str) != Some("dpop+jwt") {
        return Err(invalid("DPoP proof typ must be dpop+jwt"));
    }
    if header.get("alg").and_then(Value::as_str) != Some("ES256") {
        return Err(invalid("DPoP proof alg must be ES256"));
    }
    let jwk = public_p256_jwk(header.get("jwk"))?;
    assert_signed(&jwk, proof.signing_input, proof.signature)?;
    let clock = options.clock().unwrap_or(fallback);
    let claims = check_claims(&payload, target, options, clock.now())?;
    if let Some(access_token) = target.access_token {
        let ath = base64url_encode(&sha256(access_token.as_bytes()));
        if payload.get("ath").and_then(Value::as_str) != Some(ath.as_str()) {
            return Err(invalid("DPoP proof ath does not match"));
        }
    }
    if target.nonce_required
        && let Some(nonce) = options.nonce()
    {
        let current = match payload.get("nonce").and_then(Value::as_str) {
            Some(value) => nonce.check(value).await?,
            None => false,
        };
        if !current {
            let fresh = nonce.issue().await?;
            let fresh = HeaderValue::from_str(&fresh).map_err(OAuth2Error::unexpected)?;
            return Err(OAuth2Error::new(
                ErrorCode::UseDpopNonce,
                "DPoP proof needs the server nonce",
            )
            .with_header(DPOP_NONCE, fresh));
        }
    }
    let jwk = jwk_members(&jwk);
    let jkt = jwk_thumbprint(&jwk).map_err(|_| invalid("DPoP proof jwk must be a P-256 EC key"))?;
    let expires_at = Duration::try_from_secs_f64(claims.iat)
        .ok()
        .and_then(|iat| SystemTime::UNIX_EPOCH.checked_add(iat))
        .and_then(|iat| iat.checked_add(options.max_age))
        .and_then(|end| end.checked_add(REPLAY_RECORD_SLACK))
        .ok_or_else(|| invalid("DPoP proof iat is invalid"))?;
    let key = format!("{jkt}:{}", claims.jti);
    if !options.replay_store.spend(&key, expires_at).await? {
        return Err(invalid("DPoP proof was already used"));
    }
    Ok(Some(DpopProof { jkt, jwk }))
}

fn invalid(description: &'static str) -> OAuth2Error {
    OAuth2Error::new(ErrorCode::InvalidDpopProof, description)
}

struct CompactJws<'a> {
    header: &'a str,
    payload: &'a str,
    signature: &'a str,
    signing_input: &'a str,
}

fn compact_jws(value: &HeaderValue) -> Result<CompactJws<'_>, OAuth2Error> {
    let single = || invalid("DPoP proof must be a single compact JWS");
    let value = value.to_str().map_err(|_| single())?;
    if value.len() > MAX_PROOF_BYTES {
        return Err(single());
    }
    let mut parts = value.split('.');
    let (Some(header), Some(payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(single());
    };
    let base64url = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    };
    if !(base64url(header) && base64url(payload) && base64url(signature)) {
        return Err(single());
    }
    Ok(CompactJws {
        header,
        payload,
        signature,
        signing_input: value
            .get(..header.len() + 1 + payload.len())
            .ok_or_else(single)?,
    })
}

fn decode_json(segment: &str) -> Result<Map<String, Value>, OAuth2Error> {
    base64url_decode_canonical(segment)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .and_then(|value| match value {
            Value::Object(object) => Some(object),
            _ => None,
        })
        .ok_or_else(|| invalid("DPoP proof is not a JSON JWS"))
}

fn public_p256_jwk(value: Option<&Value>) -> Result<Jwk, OAuth2Error> {
    let Some(Value::Object(jwk)) = value else {
        return Err(invalid("DPoP proof jwk is missing"));
    };
    if PRIVATE_JWK_MEMBERS
        .iter()
        .any(|member| jwk.contains_key(*member))
    {
        return Err(invalid("DPoP proof jwk must be a public key"));
    }
    let member = |name: &str| jwk.get(name).and_then(Value::as_str);
    match (member("kty"), member("crv"), member("x"), member("y")) {
        (Some("EC"), Some("P-256"), Some(x), Some(y)) => Ok(Jwk {
            kty: "EC".into(),
            crv: Some("P-256".into()),
            x: Some(x.into()),
            y: Some(y.into()),
            ..Jwk::default()
        }),
        _ => Err(invalid("DPoP proof jwk must be a P-256 EC key")),
    }
}

fn jwk_members(jwk: &Jwk) -> Map<String, Value> {
    match serde_json::to_value(jwk) {
        Ok(Value::Object(members)) => members,
        _ => Map::new(),
    }
}

fn assert_signed(jwk: &Jwk, signing_input: &str, signature: &str) -> Result<(), OAuth2Error> {
    let valid = base64url_decode_canonical(signature).is_ok_and(|signature| {
        Active::verifying_key_from_jwk(SignatureAlgorithm::Es256, jwk)
            .is_ok_and(|key| Active::verify(&key, signing_input.as_bytes(), &signature))
    });
    if valid {
        Ok(())
    } else {
        Err(invalid("DPoP proof signature is invalid"))
    }
}

struct Claims<'a> {
    jti: &'a str,
    iat: f64,
}

fn check_claims<'a, T: OAuth2Types>(
    payload: &'a Map<String, Value>,
    target: &DpopProofTarget<'_>,
    options: &DpopOptions<T>,
    now: SystemTime,
) -> Result<Claims<'a>, OAuth2Error> {
    let jti = payload
        .get("jti")
        .and_then(Value::as_str)
        .filter(|jti| !jti.is_empty() && jti.encode_utf16().count() <= MAX_JTI_LENGTH)
        .ok_or_else(|| invalid("DPoP proof jti is invalid"))?;
    if payload.get("htm").and_then(Value::as_str) != Some(target.method.as_str()) {
        return Err(invalid("DPoP proof htm does not match"));
    }
    let same_uri = payload
        .get("htu")
        .and_then(Value::as_str)
        .and_then(|htu| Url::parse(htu).ok())
        .and_then(|htu| normalized_uri(&htu))
        .is_some_and(|htu| Some(htu) == normalized_uri(target.url));
    if !same_uri {
        return Err(invalid("DPoP proof htu does not match"));
    }
    let iat = payload
        .get("iat")
        .and_then(Value::as_f64)
        .filter(|iat| iat.is_finite())
        .ok_or_else(|| invalid("DPoP proof iat is invalid"))?;
    let now = match now.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(since) => since.as_secs_f64(),
        Err(before) => -before.duration().as_secs_f64(),
    };
    if iat < now - options.max_age.as_secs_f64() || iat > now + options.max_future.as_secs_f64() {
        return Err(invalid("DPoP proof iat is outside the window"));
    }
    Ok(Claims { jti, iat })
}

fn normalized_uri(url: &Url) -> Option<String> {
    matches!(url.scheme(), "https" | "http")
        .then(|| format!("{}{}", url.origin().ascii_serialization(), url.path()))
}
