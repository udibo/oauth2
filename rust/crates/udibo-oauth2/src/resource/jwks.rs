use std::fmt;
use std::marker::PhantomData;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use bytes::Bytes;
use futures_util::lock::Mutex as AsyncMutex;
use http::Method;
use http::header::ACCEPT;
use serde_json::{Map, Value};
use url::Url;

use super::claims::{actor_from_claims, confirmation_from_claims, time_from_epoch_seconds};
use crate::OAuth2Types;
use crate::clock::{Clock, SystemClock, is_jwt_expired};
use crate::crypto::{Active, Jwk, Provider, SignatureAlgorithm, base64url_decode_canonical};
use crate::error::{ErrorCode, OAuth2Error, ServiceError};
use crate::models::{Audience, Token};
use crate::scope::Scope;
use crate::services::TokenReader;
use crate::transport::{HttpClient, HttpLimits, send_for_json};

/// How long a [`JwksTokenReader`] serves a fetched key set before refreshing
/// it, by default.
pub const DEFAULT_JWKS_CACHE_MAX_AGE: Duration = Duration::from_secs(600);

/// How long after the last successful fetch a [`JwksTokenReader`] keeps
/// serving cached keys while refreshes fail, by default.
pub const DEFAULT_JWKS_MAX_STALE: Duration = Duration::from_secs(86_400);

/// The shortest time between two key set fetches by default.
pub const DEFAULT_JWKS_MIN_FETCH_INTERVAL: Duration = Duration::from_secs(30);

/// How long a [`JwksTokenReader`] waits for a key set or discovery document
/// by default.
pub const DEFAULT_JWKS_TIMEOUT: Duration = Duration::from_secs(5);

/// The largest key set or discovery document, in bytes, a
/// [`JwksTokenReader`] reads by default.
pub const DEFAULT_MAX_KEY_SET_BYTES: usize = 256 * 1024;

/// The leeway a [`JwksTokenReader`] applies to `exp` and `nbf` by default.
pub const DEFAULT_JWT_CLOCK_SKEW: Duration = Duration::from_secs(30);

const ACCEPTED_ALGORITHMS: [SignatureAlgorithm; 12] = [
    SignatureAlgorithm::Es256,
    SignatureAlgorithm::Es384,
    SignatureAlgorithm::Es512,
    SignatureAlgorithm::Rs256,
    SignatureAlgorithm::Rs384,
    SignatureAlgorithm::Rs512,
    SignatureAlgorithm::Ps256,
    SignatureAlgorithm::Ps384,
    SignatureAlgorithm::Ps512,
    SignatureAlgorithm::MlDsa44,
    SignatureAlgorithm::MlDsa65,
    SignatureAlgorithm::MlDsa87,
];

const ID_TOKEN_ONLY_CLAIMS: [&str; 4] = ["nonce", "at_hash", "c_hash", "s_hash"];

const MEDIA_TYPE_PREFIX: &str = "application/";

/// The claims of a validated JWT access token (RFC 9068 section 2.2), as
/// the [`JwtAccessTokenMapper`] receives them.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct JwtAccessTokenClaims {
    /// The issuer, which equals the reader's.
    pub iss: String,
    /// The subject: the user, or the client itself for a machine token.
    pub sub: String,
    /// The audiences, one of which the reader accepts.
    pub aud: Audience,
    /// Expiry, in seconds since the Unix epoch.
    pub exp: f64,
    /// Issue time, in seconds since the Unix epoch.
    pub iat: f64,
    /// Not-before time, in seconds since the Unix epoch.
    pub nbf: Option<f64>,
    /// The client id, read from the reader's client id claim (`client_id`
    /// unless [`JwksTokenReader::with_client_id_claim`] names another).
    pub client_id: String,
    /// The token identifier, read from the reader's token id claim (`jti`
    /// unless [`JwksTokenReader::with_token_id_claim`] names another).
    pub jti: String,
    /// The granted scope, from `scope`, or from `scp` as a string or array.
    pub scope: Option<String>,
    /// Every claim the token carries, extension claims included.
    pub claims: Map<String, Value>,
}

/// Projects a validated JWT access token's claims into the resource
/// server's client and user types.
///
/// Errors convert like a store's ([`ServiceError`](crate::error::ServiceError)):
/// return an [`OAuth2Error`](crate::error::OAuth2Error) itself, as
/// `Err(error.into())`, to refuse with it. Any other error, including one that
/// wraps an `OAuth2Error`, is answered as `server_error` with nothing of it on
/// the wire.
#[async_trait]
pub trait JwtAccessTokenMapper<T: OAuth2Types>: Send + Sync {
    /// The client the token was issued to; `claims.client_id` is the usual
    /// key.
    async fn client(&self, claims: &JwtAccessTokenClaims) -> Result<T::Client, ServiceError>;

    /// The user the token was issued for, or `None` for a machine token.
    /// Defaults to `None`, for a resource server that never reads the user.
    async fn user(&self, claims: &JwtAccessTokenClaims) -> Result<Option<T::User>, ServiceError> {
        let _ = claims;
        Ok(None)
    }
}

struct KeyEntry {
    jwk: Jwk,
}

#[derive(Default)]
struct KeyCache {
    entries: Arc<[KeyEntry]>,
    jwks_uri: Option<Url>,
    fetched_at: Option<SystemTime>,
    last_attempt_at: Option<SystemTime>,
    attempts: u64,
}

struct ParsedJws<'a> {
    header: Map<String, Value>,
    payload: Map<String, Value>,
    signing_input: &'a str,
    signature: Vec<u8>,
}

/// Reads JWT access tokens (RFC 9068) by verifying them against the
/// issuer's published key set, for a resource server separate from an
/// authorization server that issues signed tokens.
///
/// Keys are fetched once and cached on the reader, so a request costs no
/// call to the issuer; construct one reader and reuse it. A revoked token
/// stays valid here until it expires, which is the trade against
/// [`IntrospectionTokenReader`](super::IntrospectionTokenReader): keep
/// access token lifetimes short, or introspect where revocation must take
/// effect at once.
///
/// A token is accepted only when its signature verifies against a published
/// key the header's algorithm matches, and its `typ`, `iss`, `aud`, `exp`
/// and `nbf` satisfy the configuration. Three checks keep another JWT the
/// issuer signs, an ID token above all, from passing as an access token:
/// `typ` must be `at+jwt` (see [`with_types`](Self::with_types)), the client
/// id claim must be present, and the ID-token-only claims `nonce`,
/// `at_hash`, `c_hash` and `s_hash` are refused. `auth_time`, `acr` and
/// `amr` are allowed (RFC 9068 section 2.2.1). A `crit` header is refused,
/// since the reader understands no JWS extensions.
///
/// It verifies `ES256`/`ES384`/`ES512`, `RS256`/`RS384`/`RS512`,
/// `PS256`/`PS384`/`PS512` and `ML-DSA-44`, `-65` and `-87`; `HS*` and `none`
/// are never accepted.
pub struct JwksTokenReader<T: OAuth2Types, M, H> {
    issuer: String,
    issuer_is_http: bool,
    metadata_urls: Vec<Url>,
    audience: Vec<String>,
    algorithms: Vec<SignatureAlgorithm>,
    types: Vec<String>,
    client_id_claim: String,
    token_id_claim: String,
    clock_skew: Duration,
    clock: Arc<dyn Clock>,
    cache_max_age: Duration,
    max_stale: Duration,
    min_fetch_interval: Duration,
    timeout: Duration,
    max_response_bytes: NonZeroUsize,
    mapper: M,
    http: H,
    cache: Mutex<KeyCache>,
    refreshing: AsyncMutex<()>,
    types_marker: PhantomData<fn() -> T>,
}

impl<T: OAuth2Types, M, H> fmt::Debug for JwksTokenReader<T, M, H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwksTokenReader")
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .field("algorithms", &self.algorithms)
            .field("types", &self.types)
            .field("client_id_claim", &self.client_id_claim)
            .field("token_id_claim", &self.token_id_claim)
            .field("clock_skew", &self.clock_skew)
            .finish_non_exhaustive()
    }
}

pub(super) fn config_error(description: impl Into<std::borrow::Cow<'static, str>>) -> OAuth2Error {
    OAuth2Error::new(ErrorCode::Server, description)
}

pub(super) fn normalize_type(value: &str) -> String {
    let lowered = value.to_ascii_lowercase();
    match lowered.strip_prefix(MEDIA_TYPE_PREFIX) {
        Some(rest) => rest.to_owned(),
        None => lowered,
    }
}

fn metadata_urls_for(issuer: &Url) -> Result<Vec<Url>, OAuth2Error> {
    let origin = issuer.origin().ascii_serialization();
    let path = issuer.path().strip_suffix('/').unwrap_or(issuer.path());
    let mut urls: Vec<Url> = Vec::with_capacity(3);
    for candidate in [
        format!("{origin}/.well-known/oauth-authorization-server{path}"),
        format!("{origin}/.well-known/openid-configuration{path}"),
        format!("{origin}{path}/.well-known/openid-configuration"),
    ] {
        let url =
            Url::parse(&candidate).map_err(|_| config_error("`issuer` must be an absolute URL"))?;
        if !urls.contains(&url) {
            urls.push(url);
        }
    }
    Ok(urls)
}

impl<T: OAuth2Types, M, H> JwksTokenReader<T, M, H> {
    /// A reader for tokens `issuer` signs for any of `audience`, projected
    /// with `mapper` and fetched through `http`. The key set is discovered
    /// from `issuer` unless [`with_jwks_uri`](Self::with_jwks_uri) names it.
    ///
    /// Defaults: every supported algorithm, `at+jwt` as the only `typ`,
    /// `client_id` and `jti` as the required claims, 30 seconds of clock
    /// skew, a 10-minute cache with 30 seconds between fetches, a 5-second
    /// deadline and a 256 KiB response cap.
    ///
    /// # Errors
    ///
    /// When `issuer` is not an absolute URL or `audience` is empty.
    pub fn new(
        issuer: impl Into<String>,
        audience: impl IntoIterator<Item = impl Into<String>>,
        mapper: M,
        http: H,
    ) -> Result<Self, OAuth2Error> {
        let issuer = issuer.into();
        let issuer_url = Url::parse(&issuer)
            .ok()
            .filter(|url| !url.cannot_be_a_base())
            .ok_or_else(|| config_error("`issuer` must be an absolute URL"))?;
        let audience: Vec<String> = audience.into_iter().map(Into::into).collect();
        if audience.is_empty() {
            return Err(config_error("`audience` must name at least one value"));
        }
        Ok(Self {
            issuer_is_http: issuer_url.scheme() == "http",
            metadata_urls: metadata_urls_for(&issuer_url)?,
            issuer,
            audience,
            algorithms: ACCEPTED_ALGORITHMS.to_vec(),
            types: vec!["at+jwt".to_owned()],
            client_id_claim: "client_id".to_owned(),
            token_id_claim: "jti".to_owned(),
            clock_skew: DEFAULT_JWT_CLOCK_SKEW,
            clock: Arc::new(SystemClock),
            cache_max_age: DEFAULT_JWKS_CACHE_MAX_AGE,
            max_stale: DEFAULT_JWKS_MAX_STALE,
            min_fetch_interval: DEFAULT_JWKS_MIN_FETCH_INTERVAL,
            timeout: DEFAULT_JWKS_TIMEOUT,
            max_response_bytes: NonZeroUsize::new(DEFAULT_MAX_KEY_SET_BYTES)
                .unwrap_or(NonZeroUsize::MIN),
            mapper,
            http,
            cache: Mutex::default(),
            refreshing: AsyncMutex::new(()),
            types_marker: PhantomData,
        })
    }

    /// Fetches keys from `jwks_uri` instead of discovering it from the
    /// issuer's metadata.
    #[must_use]
    pub fn with_jwks_uri(self, jwks_uri: Url) -> Self {
        self.lock_cache().jwks_uri = Some(jwks_uri);
        self
    }

    /// Accepts only the JWS algorithms named, by their JOSE names. Pin them
    /// to what the issuer signs with when you can.
    ///
    /// # Errors
    ///
    /// When a name is not one the reader verifies, since an ignored entry
    /// would read as a policy that is not enforced.
    pub fn with_algorithms(
        mut self,
        algorithms: impl IntoIterator<Item = impl AsRef<str>>,
    ) -> Result<Self, OAuth2Error> {
        let mut accepted = Vec::new();
        for name in algorithms {
            let name = name.as_ref();
            let algorithm = SignatureAlgorithm::from_jose(name)
                .filter(|algorithm| {
                    ACCEPTED_ALGORITHMS.contains(algorithm) && algorithm.as_str() == name
                })
                .ok_or_else(|| config_error(format!("unsupported algorithm: {name}")))?;
            accepted.push(algorithm);
        }
        self.algorithms = accepted;
        Ok(self)
    }

    /// Accepts the `typ` header values named, compared case-insensitively
    /// and with an optional `application/` prefix; none skips the check.
    ///
    /// The `at+jwt` default is the first defense against an ID token
    /// replayed as an access token. Prefer having the issuer stamp `at+jwt`.
    /// When widening this to `jwt`, give the API an audience that is not one
    /// of your client ids, since an ID token's `aud` is a client id.
    #[must_use]
    pub fn with_types(mut self, types: impl IntoIterator<Item = impl AsRef<str>>) -> Self {
        self.types = types
            .into_iter()
            .map(|value| normalize_type(value.as_ref()))
            .collect();
        self
    }

    /// Reads the client id from `claim`, for an issuer that deviates from
    /// RFC 9068's `client_id`. The claim is still required on every token.
    #[must_use]
    pub fn with_client_id_claim(mut self, claim: impl Into<String>) -> Self {
        self.client_id_claim = claim.into();
        self
    }

    /// Reads the token identifier from `claim`, for an issuer that deviates
    /// from RFC 9068's `jti`. The claim is still required on every token.
    #[must_use]
    pub fn with_token_id_claim(mut self, claim: impl Into<String>) -> Self {
        self.token_id_claim = claim.into();
        self
    }

    /// Sets the leeway applied to `exp` and `nbf`. The resource server
    /// checks the token's expiry again with its own skew, which defaults to
    /// none.
    #[must_use]
    pub fn with_clock_skew(mut self, clock_skew: Duration) -> Self {
        self.clock_skew = clock_skew;
        self
    }

    /// Sets the time source for claim checks and the key cache.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Sets how long a fetched key set is served before a read refreshes
    /// it. A refresh that fails keeps the cached keys, for up to the max
    /// stale age ([`with_max_stale`](Self::with_max_stale)).
    #[must_use]
    pub fn with_cache_max_age(mut self, cache_max_age: Duration) -> Self {
        self.cache_max_age = cache_max_age;
        self
    }

    /// Sets how long after the last successful fetch the cached keys keep
    /// serving while refreshes fail ([`DEFAULT_JWKS_MAX_STALE`] unless set).
    /// Past it the cached keys are dropped and reads fail with
    /// `temporarily_unavailable` until a fetch succeeds (or `server_error`
    /// when the key set answers with an error status or a malformed body),
    /// so a key the issuer has withdrawn stops verifying even when the key
    /// set is unreachable. A value shorter than the minimum fetch interval
    /// counts as that interval, so a dropped key set can always be fetched
    /// again. [`Duration::MAX`] keeps serving them for as long as refreshes
    /// fail.
    #[must_use]
    pub fn with_max_stale(mut self, max_stale: Duration) -> Self {
        self.max_stale = max_stale;
        self
    }

    /// Sets the shortest time between two fetches. It keeps a flood of
    /// tokens with unknown key ids from turning the reader into an
    /// amplifier against the issuer; a rotation is seen at most one interval
    /// late. Zero is for tests only.
    #[must_use]
    pub fn with_min_fetch_interval(mut self, min_fetch_interval: Duration) -> Self {
        self.min_fetch_interval = min_fetch_interval;
        self
    }

    /// Sets how long to wait for a key set or discovery document.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets the largest key set or discovery document, in bytes, to read.
    #[must_use]
    pub fn with_max_response_bytes(mut self, max_response_bytes: NonZeroUsize) -> Self {
        self.max_response_bytes = max_response_bytes;
        self
    }

    /// The issuer tokens must name.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    fn lock_cache(&self) -> std::sync::MutexGuard<'_, KeyCache> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn accepts_type(&self, typ: Option<&Value>) -> bool {
        if self.types.is_empty() {
            return true;
        }
        typ.and_then(Value::as_str)
            .is_some_and(|typ| self.types.contains(&normalize_type(typ)))
    }

    fn validated_claims(&self, mut claims: Map<String, Value>) -> Option<JwtAccessTokenClaims> {
        if claims.get("iss").and_then(Value::as_str) != Some(self.issuer.as_str()) {
            return None;
        }
        let required = |name: &str| match claims.get(name) {
            Some(Value::String(value)) if !value.is_empty() => Some(value.clone()),
            _ => None,
        };
        let client_id = required(&self.client_id_claim)?;
        let jti = required(&self.token_id_claim)?;
        let sub = required("sub")?;
        let iat = claims.get("iat").and_then(Value::as_f64)?;
        if ID_TOKEN_ONLY_CLAIMS
            .iter()
            .any(|claim| claims.contains_key(*claim))
        {
            return None;
        }
        let aud = match claims.get("aud") {
            Some(Value::String(one)) => Audience::One(one.clone()),
            Some(Value::Array(many)) => Audience::Many(
                many.iter()
                    .filter_map(|value| value.as_str().map(str::to_owned))
                    .collect(),
            ),
            _ => return None,
        };
        let audiences: &[String] = match &aud {
            Audience::One(one) => std::slice::from_ref(one),
            Audience::Many(many) => many,
        };
        if !audiences.iter().any(|value| self.audience.contains(value)) {
            return None;
        }

        let now = self.clock.now();
        if is_jwt_expired(now, claims.get("exp"), self.clock_skew, true) {
            return None;
        }
        let exp = claims.get("exp").and_then(Value::as_f64)?;
        let nbf = match claims.get("nbf") {
            None => None,
            Some(nbf) => {
                let nbf = nbf.as_f64()?;
                let now_seconds = now
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .map_or(0.0, |since| since.as_secs() as f64);
                if nbf - self.clock_skew.as_secs_f64() > now_seconds {
                    return None;
                }
                Some(nbf)
            }
        };
        let scope = scope_text(&claims);
        Some(JwtAccessTokenClaims {
            iss: self.issuer.clone(),
            sub,
            aud,
            exp,
            iat,
            nbf,
            client_id,
            jti,
            scope,
            claims: std::mem::take(&mut claims),
        })
    }

    fn matching(&self, kid: Option<&str>, algorithm: SignatureAlgorithm) -> Vec<Jwk> {
        let entries = Arc::clone(&self.lock_cache().entries);
        entries
            .iter()
            .filter(|entry| {
                let jwk = &entry.jwk;
                kid.is_none_or(|kid| jwk.kid.as_deref() == Some(kid))
                    && jwk
                        .alg
                        .as_deref()
                        .is_none_or(|alg| alg == algorithm.as_str())
                    && jwk.kty == algorithm.key_type()
                    && algorithm
                        .curve()
                        .is_none_or(|curve| jwk.crv.as_deref() == Some(curve))
            })
            .map(|entry| entry.jwk.clone())
            .collect()
    }
}

fn scope_text(claims: &Map<String, Value>) -> Option<String> {
    if let Some(Value::String(scope)) = claims.get("scope")
        && !scope.is_empty()
    {
        return Some(scope.clone());
    }
    match claims.get("scp") {
        Some(Value::Array(scopes)) => {
            let joined = scopes
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(" ");
            (!joined.is_empty()).then_some(joined)
        }
        Some(Value::String(scope)) if !scope.is_empty() => Some(scope.clone()),
        _ => None,
    }
}

fn parse_jws(jwt: &str) -> Option<ParsedJws<'_>> {
    let mut parts = jwt.split('.');
    let (Some(header), Some(payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    let object = |part: &str| -> Option<Map<String, Value>> {
        let bytes = base64url_decode_canonical(part).ok()?;
        match serde_json::from_slice(&bytes).ok()? {
            Value::Object(map) => Some(map),
            _ => None,
        }
    };
    Some(ParsedJws {
        header: object(header)?,
        payload: object(payload)?,
        signing_input: jwt.get(..header.len() + 1 + payload.len())?,
        signature: base64url_decode_canonical(signature).ok()?,
    })
}

fn usable_for_verification(jwk: &Map<String, Value>) -> bool {
    let kty = jwk.get("kty").and_then(Value::as_str);
    if !matches!(kty, Some("EC" | "RSA" | "AKP")) {
        return false;
    }
    let alg = jwk.get("alg");
    if kty == Some("AKP") && alg.is_none() {
        return false;
    }
    if jwk.get("use").is_some_and(|value| value != "sig") {
        return false;
    }
    if let Some(ops) = jwk.get("key_ops") {
        let verifies = ops
            .as_array()
            .is_some_and(|ops| ops.iter().any(|op| op == "verify"));
        if !verifies {
            return false;
        }
    }
    alg.is_none_or(|alg| {
        alg.as_str()
            .and_then(SignatureAlgorithm::from_jose)
            .is_some_and(|algorithm| {
                ACCEPTED_ALGORITHMS.contains(&algorithm) && alg.as_str() == Some(algorithm.as_str())
            })
    })
}

fn verify_any(candidates: &[Jwk], algorithm: SignatureAlgorithm, parsed: &ParsedJws<'_>) -> bool {
    candidates.iter().any(|jwk| {
        Active::verifying_key_from_jwk(algorithm, jwk).is_ok_and(|key| {
            Active::verify(&key, parsed.signing_input.as_bytes(), &parsed.signature)
        })
    })
}

fn elapsed_since(now: SystemTime, then: Option<SystemTime>) -> Option<Duration> {
    then.map(|then| now.duration_since(then).unwrap_or(Duration::ZERO))
}

impl<T, M, H> JwksTokenReader<T, M, H>
where
    T: OAuth2Types,
    M: Send + Sync,
    H: HttpClient,
{
    async fn verified(
        &self,
        parsed: &ParsedJws<'_>,
        algorithm: SignatureAlgorithm,
        kid: Option<&str>,
    ) -> Result<bool, OAuth2Error> {
        self.ensure_keys().await?;
        let candidates = self.matching(kid, algorithm);
        if verify_any(&candidates, algorithm, parsed) {
            return Ok(true);
        }
        if kid.is_some() && !candidates.is_empty() {
            return Ok(false);
        }
        let _ = self.refresh().await;
        Ok(verify_any(
            &self.matching(kid, algorithm),
            algorithm,
            parsed,
        ))
    }

    async fn ensure_keys(&self) -> Result<(), OAuth2Error> {
        if self.drop_expired_keys() {
            return self.refresh().await;
        }
        let fetched_at = self.lock_cache().fetched_at;
        let stale =
            elapsed_since(self.clock.now(), fetched_at).is_some_and(|age| age > self.cache_max_age);
        if stale && let Some(guard) = self.refreshing.try_lock() {
            let _ = self.refresh_holding(guard, None).await;
            if self.drop_expired_keys() {
                return Err(OAuth2Error::new(
                    ErrorCode::TemporarilyUnavailable,
                    "jwks is unavailable",
                ));
            }
        }
        Ok(())
    }

    fn drop_expired_keys(&self) -> bool {
        let now = self.clock.now();
        let mut cache = self.lock_cache();
        let max_stale = self.max_stale.max(self.min_fetch_interval);
        if elapsed_since(now, cache.fetched_at).is_some_and(|age| age > max_stale) {
            cache.entries = Arc::from(Vec::new());
        }
        cache.entries.is_empty()
    }

    async fn refresh(&self) -> Result<(), OAuth2Error> {
        let seen = self.lock_cache().attempts;
        let guard = self.refreshing.lock().await;
        self.refresh_holding(guard, Some(seen)).await
    }

    async fn refresh_holding(
        &self,
        guard: futures_util::lock::MutexGuard<'_, ()>,
        seen: Option<u64>,
    ) -> Result<(), OAuth2Error> {
        let now = self.clock.now();
        let skip = {
            let cache = self.lock_cache();
            let joined = seen.is_some_and(|seen| seen != cache.attempts);
            let throttled = elapsed_since(now, cache.last_attempt_at)
                .is_some_and(|elapsed| elapsed < self.min_fetch_interval);
            (joined || throttled).then_some(cache.entries.is_empty())
        };
        if let Some(empty) = skip {
            return if empty {
                Err(OAuth2Error::new(
                    ErrorCode::TemporarilyUnavailable,
                    "jwks is unavailable",
                ))
            } else {
                Ok(())
            };
        }
        let result = self.load().await;
        {
            let mut cache = self.lock_cache();
            cache.last_attempt_at = Some(self.clock.now());
            cache.attempts += 1;
        }
        drop(guard);
        result
    }

    fn limits(&self) -> HttpLimits {
        HttpLimits::new(self.timeout, self.max_response_bytes.get())
    }

    async fn get_json(&self, url: &Url, label: &str) -> Result<Value, OAuth2Error> {
        let request = http::Request::builder()
            .method(Method::GET)
            .uri(url.as_str())
            .header(ACCEPT, "application/json")
            .body(Bytes::new())
            .map_err(OAuth2Error::unexpected)?;
        send_for_json(&self.http, request, self.limits(), label).await
    }

    async fn load(&self) -> Result<(), OAuth2Error> {
        let configured = self.lock_cache().jwks_uri.clone();
        let jwks_uri = match configured {
            Some(uri) => uri,
            None => self.discover_jwks_uri().await?,
        };
        let body = self.get_json(&jwks_uri, "jwks").await?;
        let Some(Value::Array(keys)) = body.get("keys") else {
            return Err(config_error("jwks response has no `keys` array"));
        };
        let entries: Arc<[KeyEntry]> = keys
            .iter()
            .filter_map(Value::as_object)
            .filter(|jwk| usable_for_verification(jwk))
            .filter_map(|jwk| serde_json::from_value(Value::Object(jwk.clone())).ok())
            .map(|jwk| KeyEntry { jwk })
            .collect();
        let mut cache = self.lock_cache();
        cache.entries = entries;
        cache.jwks_uri = Some(jwks_uri);
        cache.fetched_at = Some(self.clock.now());
        Ok(())
    }

    async fn discover_jwks_uri(&self) -> Result<Url, OAuth2Error> {
        let mut transient: Option<OAuth2Error> = None;
        let mut document: Option<OAuth2Error> = None;
        let mut last: Option<OAuth2Error> = None;
        for url in &self.metadata_urls {
            let error = match self.get_json(url, "discovery").await {
                Ok(metadata) => match self.jwks_uri_from(&metadata) {
                    Ok(jwks_uri) => return Ok(jwks_uri),
                    Err(error) => {
                        document.get_or_insert_with(|| error.clone());
                        error
                    }
                },
                Err(error) => error,
            };
            if error.code() == ErrorCode::TemporarilyUnavailable {
                transient.get_or_insert_with(|| error.clone());
            }
            last = Some(error);
        }
        Err(transient
            .or(document)
            .or(last)
            .unwrap_or_else(|| config_error("discovery failed")))
    }

    fn jwks_uri_from(&self, metadata: &Value) -> Result<Url, OAuth2Error> {
        if metadata.get("issuer").and_then(Value::as_str) != Some(self.issuer.as_str()) {
            return Err(config_error(
                "discovery metadata does not name the configured issuer",
            ));
        }
        let Some(jwks_uri) = metadata.get("jwks_uri").and_then(Value::as_str) else {
            return Err(config_error("discovery metadata has no `jwks_uri`"));
        };
        Url::parse(jwks_uri)
            .ok()
            .filter(|url| {
                url.scheme() == "https" || (url.scheme() == "http" && self.issuer_is_http)
            })
            .ok_or_else(|| config_error("discovery metadata names a `jwks_uri` that is not https"))
    }
}

#[async_trait]
impl<T, M, H> TokenReader<T> for JwksTokenReader<T, M, H>
where
    T: OAuth2Types,
    M: JwtAccessTokenMapper<T>,
    H: HttpClient,
{
    /// The token `access_token` stands for, or `None` when it is malformed,
    /// signed by an unknown or unaccepted key, or fails a claim check.
    ///
    /// When no published key verifies the signature the reader refreshes
    /// its keys, at most once per minimum fetch interval and once for
    /// concurrent callers. A token whose `kid` matched a cached key and
    /// still failed is a forgery, not a rotation, and causes no fetch. A
    /// stale cache is refreshed by the first read that finds it stale while
    /// no refresh is running; others keep the cached keys until the max
    /// stale age has passed.
    ///
    /// # Errors
    ///
    /// With no keys cached: `temporarily_unavailable` when the key set or
    /// discovery document cannot be reached or answers `5xx`, so a down
    /// issuer is never reported as a bad token; `server_error` when the key
    /// set answers a redirect, another status or a body that is not a key
    /// set, a document is too large, or discovery finds no metadata naming
    /// the issuer with an acceptable `jwks_uri`. Once keys are cached a
    /// failed refresh keeps them. Whatever the mapper returns.
    async fn get_token(&self, access_token: &str) -> Result<Option<Token<T>>, ServiceError> {
        let Some(parsed) = parse_jws(access_token) else {
            return Ok(None);
        };
        if parsed.header.contains_key("crit") {
            return Ok(None);
        }
        let Some(algorithm) = parsed
            .header
            .get("alg")
            .and_then(Value::as_str)
            .and_then(|alg| {
                SignatureAlgorithm::from_jose(alg).filter(|algorithm| algorithm.as_str() == alg)
            })
            .filter(|algorithm| self.algorithms.contains(algorithm))
        else {
            return Ok(None);
        };
        if !self.accepts_type(parsed.header.get("typ")) {
            return Ok(None);
        }
        let kid = parsed.header.get("kid").and_then(Value::as_str);
        if !self.verified(&parsed, algorithm, kid).await? {
            return Ok(None);
        }

        let Some(claims) = self.validated_claims(parsed.payload) else {
            return Ok(None);
        };
        let (Ok(actor), Ok(confirmation)) = (
            actor_from_claims(&claims.claims),
            confirmation_from_claims(&claims.claims),
        ) else {
            return Ok(None);
        };
        let Some(expires_at) = time_from_epoch_seconds(claims.exp) else {
            return Ok(None);
        };
        let scope = match claims.scope.as_deref() {
            None => None,
            Some(scope) => match scope.parse::<Scope>() {
                Ok(scope) => Some(scope),
                Err(_) => return Ok(None),
            },
        };

        let client = self.mapper.client(&claims).await?;
        let user = self.mapper.user(&claims).await?;

        let mut token = Token::new(access_token, client);
        token.access_token_expires_at = Some(expires_at);
        token.user = user;
        token.scope = scope;
        token.actor = actor;
        token.confirmation = confirmation;
        token.claims = Some(claims.claims);
        Ok(Some(token))
    }
}

#[cfg(test)]
mod tests;
