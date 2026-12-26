//! Signature verification of ID tokens against an issuer's JWKS, shared by
//! [`DirectClient`](super::DirectClient), the BFF and the external sign-in
//! connectors.

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use futures_util::lock::Mutex as AsyncMutex;
use http::{Method, Request};
use serde_json::{Map, Value};

use super::http::sanitize_provider_text;
use crate::clock::{Clock, SystemClock};
use crate::crypto::{PublicKeyAlgorithm, VerifyingKey, base64url_decode_canonical};
use crate::transport::{HttpClient, HttpError, HttpLimits};

/// How long a fetched JWKS is reused before it is fetched again.
pub const ID_TOKEN_JWKS_TTL: Duration = Duration::from_secs(60 * 60);

/// The shortest time between two JWKS fetches caused by an ID token whose
/// `kid` the cached set lacks, so a stream of unknown kids cannot turn every
/// sign-in into a fetch. A failed fetch is not retried sooner either.
pub const UNKNOWN_KID_REFETCH_INTERVAL: Duration = Duration::from_secs(30);

/// The most JWKS bytes read (`max_key_set_bytes` in `spec/defaults.yaml`).
pub const MAX_JWKS_BYTES: usize = 256 * 1024;

/// The most keys a JWKS may hold.
pub const MAX_JWKS_KEYS: usize = 128;

/// The deadline on a JWKS request.
pub const JWKS_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) const ID_TOKEN_TYPES: &[&str] = &["JWT", "application/jwt"];

const MIN_RSA_BITS: usize = 2048;

/// The ID token algorithms verified unless told otherwise.
pub const DEFAULT_ID_TOKEN_ALGORITHMS: &[&str] = &["ES256", "RS256"];

/// The ID token algorithms this crate can verify. The ML-DSA levels (FIPS
/// 204) are off until [`IdTokenKeySet::with_algorithms`] names them.
pub const SUPPORTED_ID_TOKEN_ALGORITHMS: &[&str] =
    &["ES256", "RS256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];

type Jwks = Arc<Vec<Map<String, Value>>>;

/// Why an ID token was refused, for logs. The message may quote values the
/// token or the issuer chose, flattened and cut at 200 characters.
#[derive(Debug)]
pub struct IdTokenRejected {
    kind: IdTokenRejectedKind,
    message: String,
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
}

/// What kind of rule an ID token failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum IdTokenRejectedKind {
    /// The token, its signature, its keys or a claim other than `nonce`.
    Invalid,
    /// The `nonce` is not the one sent with the authorization request.
    NonceMismatch,
    /// There is nothing to verify the token against: the client has no key
    /// source, or the authorization server publishes no `jwks_uri`.
    NoKeySource,
}

impl IdTokenRejected {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            kind: IdTokenRejectedKind::Invalid,
            message: message.into(),
            source: None,
        }
    }

    pub(crate) fn with_kind(kind: IdTokenRejectedKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            source: None,
        }
    }

    fn with_source(mut self, source: impl std::error::Error + Send + Sync + 'static) -> Self {
        self.source = Some(Box::new(source));
        self
    }

    /// What kind of rule the token failed.
    #[must_use]
    pub fn kind(&self) -> IdTokenRejectedKind {
        self.kind
    }

    /// The reason, for logs.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Moves the underlying cause out, such as the transport error of a
    /// failed JWKS fetch.
    #[must_use]
    pub fn into_source(self) -> Option<Box<dyn std::error::Error + Send + Sync>> {
        self.source
    }
}

impl fmt::Display for IdTokenRejected {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for IdTokenRejected {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|source| source as &(dyn std::error::Error + 'static))
    }
}

pub(crate) fn quote(value: Option<&Value>) -> String {
    sanitize_provider_text(&match value {
        Some(Value::String(text)) => text.clone(),
        Some(other) => other.to_string(),
        None => "undefined".to_owned(),
    })
}

#[derive(Default)]
struct KeyCache {
    keys: Option<(Jwks, SystemTime)>,
    attempted: Option<SystemTime>,
    failed: bool,
    generation: u64,
}

fn rsa_modulus_bits(n: &str) -> usize {
    let Ok(bytes) = base64url_decode_canonical(n) else {
        return 0;
    };
    let Some(first) = bytes.iter().position(|byte| *byte != 0) else {
        return 0;
    };
    #[allow(clippy::indexing_slicing, reason = "position found a byte at `first`")]
    let leading = bytes[first].leading_zeros() as usize;
    (bytes.len() - first) * 8 - leading
}

fn algorithm(alg: &str) -> Option<(PublicKeyAlgorithm, &'static str, Option<&'static str>)> {
    match alg {
        "ES256" => Some((PublicKeyAlgorithm::Es256, "EC", Some("P-256"))),
        "RS256" => Some((PublicKeyAlgorithm::Rs256, "RSA", None)),
        "ML-DSA-44" => Some((PublicKeyAlgorithm::MlDsa44, "AKP", None)),
        "ML-DSA-65" => Some((PublicKeyAlgorithm::MlDsa65, "AKP", None)),
        "ML-DSA-87" => Some((PublicKeyAlgorithm::MlDsa87, "AKP", None)),
        _ => None,
    }
}

fn published_keys(keys: Option<&Value>, what: &str) -> Result<Jwks, IdTokenRejected> {
    let Some(Value::Array(keys)) = keys else {
        return Err(IdTokenRejected::new(format!(
            "{what} has no \"keys\" array."
        )));
    };
    if keys.len() > MAX_JWKS_KEYS {
        return Err(IdTokenRejected::new(format!(
            "{what} has more than {MAX_JWKS_KEYS} keys."
        )));
    }
    Ok(Arc::new(
        keys.iter().filter_map(Value::as_object).cloned().collect(),
    ))
}

/// One issuer's ID token keys: a JWKS fetched from a URL and cached for
/// [`ID_TOKEN_JWKS_TTL`], or a key set the application supplies.
///
/// A token whose `kid` the cached set lacks fetches the set again, at most
/// once every [`UNKNOWN_KID_REFETCH_INTERVAL`]. Concurrent callers share one
/// fetch. A failed fetch refuses the token, keeps the cached set, and is not
/// retried for [`UNKNOWN_KID_REFETCH_INTERVAL`]. The JWKS request follows no
/// redirect, reads at most [`MAX_JWKS_BYTES`], and the set may hold at most
/// [`MAX_JWKS_KEYS`] keys.
///
/// Share one set (in an [`Arc`]) between everything that verifies the same
/// issuer's tokens, so they share its cache.
///
/// # Examples
///
/// ```
/// use std::sync::Arc;
/// use udibo_oauth2::client::IdTokenKeySet;
///
/// let keys = IdTokenKeySet::from_jwks(&serde_json::json!({
///     "keys": [{ "kty": "EC", "crv": "P-256", "kid": "k1",
///                "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
///                "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0" }]
/// }))
/// .unwrap();
/// let _shared = Arc::new(keys);
/// ```
pub struct IdTokenKeySet {
    label: String,
    algorithms: Vec<String>,
    require_kid: bool,
    http: Option<Arc<dyn HttpClient>>,
    fixed: Option<Jwks>,
    clock: Arc<dyn Clock>,
    cache: Mutex<KeyCache>,
    fetching: AsyncMutex<()>,
}

impl fmt::Debug for IdTokenKeySet {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IdTokenKeySet")
            .field("label", &self.label)
            .field("algorithms", &self.algorithms)
            .field("fixed", &self.fixed.is_some())
            .finish_non_exhaustive()
    }
}

impl IdTokenKeySet {
    /// Keys fetched through `http` from the JWKS URL each
    /// [`verify`](Self::verify) call names.
    #[must_use]
    pub fn new(http: Arc<dyn HttpClient>) -> Self {
        Self::build(Some(http), None)
    }

    /// The keys in `jwks` (`{ "keys": [...] }`); nothing is fetched, and
    /// rotation is the application's job.
    ///
    /// # Errors
    ///
    /// `jwks` has no `keys` array, or more than [`MAX_JWKS_KEYS`] keys.
    pub fn from_jwks(jwks: &Value) -> Result<Self, IdTokenRejected> {
        let keys = published_keys(jwks.get("keys"), "the configured ID token key set")?;
        Ok(Self::build(None, Some(keys)))
    }

    fn build(http: Option<Arc<dyn HttpClient>>, fixed: Option<Jwks>) -> Self {
        Self {
            label: "the authorization server".to_owned(),
            algorithms: DEFAULT_ID_TOKEN_ALGORITHMS
                .iter()
                .map(|alg| (*alg).to_owned())
                .collect(),
            require_kid: false,
            http,
            fixed,
            clock: Arc::new(SystemClock),
            cache: Mutex::new(KeyCache::default()),
            fetching: AsyncMutex::new(()),
        }
    }

    /// Accepts only `algorithms` (default [`DEFAULT_ID_TOKEN_ALGORITHMS`]).
    /// Name an ML-DSA level here to accept post-quantum ID tokens; its `AKP`
    /// key must carry the same `alg` as the token (RFC 9964).
    ///
    /// # Errors
    ///
    /// `algorithms` is empty or names one this crate cannot verify (only
    /// [`SUPPORTED_ID_TOKEN_ALGORITHMS`]; never `none` or a symmetric one).
    pub fn with_algorithms(mut self, algorithms: &[&str]) -> Result<Self, IdTokenRejected> {
        if algorithms.is_empty() {
            return Err(IdTokenRejected::new(
                "the ID token algorithms must name at least one algorithm",
            ));
        }
        if let Some(alg) = algorithms.iter().find(|alg| algorithm(alg).is_none()) {
            return Err(IdTokenRejected::new(format!(
                "ID token algorithm \"{alg}\" cannot be verified; use {}",
                SUPPORTED_ID_TOKEN_ALGORITHMS.join(" or ")
            )));
        }
        self.algorithms = algorithms.iter().map(|alg| (*alg).to_owned()).collect();
        Ok(self)
    }

    /// Refuses a token whose header names no `kid`.
    #[must_use]
    pub fn requiring_kid(mut self) -> Self {
        self.require_kid = true;
        self
    }

    /// Names the issuer in refusal messages, such as `"Apple"`.
    #[must_use]
    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = label.into();
        self
    }

    /// The time source for the cache.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// The accepted algorithms.
    #[must_use]
    pub fn algorithms(&self) -> &[String] {
        &self.algorithms
    }

    /// Whether the keys come from the application rather than a URL.
    #[must_use]
    pub fn is_fixed(&self) -> bool {
        self.fixed.is_some()
    }

    fn age(&self, fetched_at: SystemTime) -> Duration {
        self.clock
            .now()
            .duration_since(fetched_at)
            .unwrap_or_default()
    }

    fn state(&self) -> std::sync::MutexGuard<'_, KeyCache> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn unavailable(&self) -> IdTokenRejected {
        IdTokenRejected::new(format!(
            "{}'s JWKS endpoint failed less than {}s ago; not asking again yet.",
            self.label,
            UNKNOWN_KID_REFETCH_INTERVAL.as_secs()
        ))
    }

    async fn download(&self, jwks_uri: &str) -> Result<Jwks, IdTokenRejected> {
        let source = format!("{}'s JWKS endpoint", self.label);
        let Some(http) = &self.http else {
            return Err(IdTokenRejected::new("no JWKS can be fetched"));
        };
        let request = Request::builder()
            .method(Method::GET)
            .uri(jwks_uri)
            .header("accept", "application/json")
            .body(Bytes::new())
            .map_err(|error| {
                IdTokenRejected::new(format!("{source} is not a usable URL.")).with_source(error)
            })?;
        let response = http
            .send(
                request,
                HttpLimits::new(JWKS_REQUEST_TIMEOUT, MAX_JWKS_BYTES),
            )
            .await
            .map_err(|error| {
                let message = match &error {
                    HttpError::ResponseTooLarge { limit } => format!(
                        "{source} response exceeded {limit} bytes — refusing to parse a response \
                         this large."
                    ),
                    other => format!(
                        "could not reach {source} ({}). Try again.",
                        sanitize_provider_text(&other.to_string())
                    ),
                };
                IdTokenRejected::new(message).with_source(error)
            })?;
        if !response.status().is_success() {
            return Err(IdTokenRejected::new(format!(
                "{source} responded with HTTP {}.",
                response.status().as_u16()
            )));
        }
        let document: Value = serde_json::from_slice(response.body()).map_err(|error| {
            IdTokenRejected::new(format!(
                "{source} returned invalid JSON ({}).",
                sanitize_provider_text(&error.to_string())
            ))
            .with_source(error)
        })?;
        published_keys(document.get("keys"), &source)
    }

    async fn fetch(&self, jwks_uri: &str, seen: u64) -> Result<Jwks, IdTokenRejected> {
        let _flight = self.fetching.lock().await;
        {
            let state = self.state();
            if state.generation != seen {
                return match (&state.keys, state.failed) {
                    (Some((keys, _)), false) => Ok(Arc::clone(keys)),
                    _ => Err(self.unavailable()),
                };
            }
        }
        let started = self.clock.now();
        let outcome = self.download(jwks_uri).await;
        let mut state = self.state();
        state.generation += 1;
        state.attempted = Some(started);
        state.failed = outcome.is_err();
        if let Ok(keys) = &outcome {
            state.keys = Some((Arc::clone(keys), started));
        }
        outcome
    }

    async fn keys(&self, jwks_uri: Option<&str>) -> Result<Jwks, IdTokenRejected> {
        if let Some(fixed) = &self.fixed {
            return Ok(Arc::clone(fixed));
        }
        let Some(jwks_uri) = jwks_uri else {
            return Err(IdTokenRejected::with_kind(
                IdTokenRejectedKind::NoKeySource,
                format!("{} publishes no jwks_uri.", self.label),
            ));
        };
        let seen = {
            let state = self.state();
            if let Some((keys, fetched_at)) = &state.keys
                && self.age(*fetched_at) < ID_TOKEN_JWKS_TTL
            {
                return Ok(Arc::clone(keys));
            }
            if state.failed
                && state
                    .attempted
                    .is_some_and(|at| self.age(at) < UNKNOWN_KID_REFETCH_INTERVAL)
            {
                return Err(self.unavailable());
            }
            state.generation
        };
        self.fetch(jwks_uri, seen).await
    }

    async fn refetch_for_unknown_kid(&self, jwks_uri: Option<&str>) -> Option<Jwks> {
        if self.fixed.is_some() {
            return None;
        }
        let jwks_uri = jwks_uri?;
        let seen = {
            let state = self.state();
            if state
                .attempted
                .is_some_and(|at| self.age(at) < UNKNOWN_KID_REFETCH_INTERVAL)
            {
                return None;
            }
            state.generation
        };
        self.fetch(jwks_uri, seen).await.ok()
    }

    fn decode_segment(
        &self,
        segment: &str,
        name: &str,
    ) -> Result<Map<String, Value>, IdTokenRejected> {
        let malformed = || {
            IdTokenRejected::new(format!(
                "{} returned a malformed id_token {name}.",
                self.label
            ))
        };
        if segment.is_empty() {
            return Err(malformed());
        }
        let bytes =
            base64url_decode_canonical(segment).map_err(|error| malformed().with_source(error))?;
        match serde_json::from_slice::<Value>(&bytes) {
            Ok(Value::Object(object)) => Ok(object),
            _ => Err(malformed()),
        }
    }

    /// The claims of `id_token` once its signature verifies, with the
    /// `alg` it was signed with. `jwks_uri` names where to fetch the keys;
    /// a set built with [`from_jwks`](Self::from_jwks) ignores it.
    ///
    /// Only the signature, `alg`, `typ` (when present, `JWT`), `crit`
    /// (refused) and `kid` are checked here; check the claims with
    /// [`check_id_token_claims`](super::check_id_token_claims).
    ///
    /// # Errors
    ///
    /// The token is malformed, uses an algorithm not accepted, has a `crit`
    /// header, names no published key, does not verify, or the JWKS cannot
    /// be fetched.
    pub async fn verify(
        &self,
        jwks_uri: Option<&str>,
        id_token: &str,
    ) -> Result<(Map<String, Value>, String), IdTokenRejected> {
        self.verify_typed(jwks_uri, id_token, ID_TOKEN_TYPES).await
    }

    pub(crate) async fn verify_typed(
        &self,
        jwks_uri: Option<&str>,
        id_token: &str,
        types: &[&str],
    ) -> Result<(Map<String, Value>, String), IdTokenRejected> {
        self.verify_signed(jwks_uri, id_token, types)
            .await
            .map(|(claims, alg, _)| (claims, alg))
    }

    /// Verify an ID token and return its claims and the JWK that verified it.
    /// A provider may bind an issuer to that key. Matching only by `kid` is
    /// insufficient when multiple keys have the same ID.
    ///
    /// # Errors
    ///
    /// Returns the same rejections as [`Self::verify`].
    pub async fn verify_with_key(
        &self,
        jwks_uri: Option<&str>,
        id_token: &str,
    ) -> Result<(Map<String, Value>, Map<String, Value>), IdTokenRejected> {
        self.verify_signed(jwks_uri, id_token, ID_TOKEN_TYPES)
            .await
            .map(|(claims, _, key)| (claims, key))
    }

    async fn verify_signed(
        &self,
        jwks_uri: Option<&str>,
        id_token: &str,
        types: &[&str],
    ) -> Result<(Map<String, Value>, String, Map<String, Value>), IdTokenRejected> {
        let label = &self.label;
        let parts: Vec<&str> = id_token.split('.').collect();
        let [header_part, payload_part, signature_part] = parts.as_slice() else {
            return Err(IdTokenRejected::new(format!(
                "{label} returned a malformed id_token."
            )));
        };
        let header = self.decode_segment(header_part, "header")?;
        let claims = self.decode_segment(payload_part, "payload")?;
        let signature = base64url_decode_canonical(signature_part)
            .ok()
            .filter(|signature| !signature.is_empty())
            .ok_or_else(|| {
                IdTokenRejected::new(format!(
                    "{label} returned an id_token with a malformed signature."
                ))
            })?;
        let alg = header.get("alg");
        let Some((alg_name, (key_algorithm, kty, crv))) = alg
            .and_then(Value::as_str)
            .filter(|alg| self.algorithms.iter().any(|allowed| allowed == alg))
            .and_then(|alg| algorithm(alg).map(|spec| (alg, spec)))
        else {
            return Err(IdTokenRejected::new(format!(
                "{label}'s id_token is signed with \"{}\", which is not one of {}.",
                quote(alg),
                self.algorithms.join(", ")
            )));
        };
        if header.contains_key("crit") {
            return Err(IdTokenRejected::new(format!(
                "{label}'s id_token has a \"crit\" header, which is refused."
            )));
        }
        if let Some(typ) = header.get("typ")
            && !typ.as_str().is_some_and(|typ| {
                types
                    .iter()
                    .any(|allowed| typ.eq_ignore_ascii_case(allowed))
            })
        {
            return Err(IdTokenRejected::new(format!(
                "{label}'s token has typ \"{}\", which is not one of {}.",
                quote(Some(typ)),
                types.join(", ")
            )));
        }
        let kid = match header.get("kid") {
            None => None,
            Some(Value::String(kid)) if kid.is_empty() && self.require_kid => None,
            Some(Value::String(kid)) => Some(kid.as_str()),
            Some(_) => {
                return Err(IdTokenRejected::new(format!(
                    "{label}'s id_token has a \"kid\" that is not a string."
                )));
            }
        };
        if self.require_kid && kid.is_none() {
            return Err(IdTokenRejected::new(format!(
                "{label}'s id_token header has no \"kid\" — refusing to bind it to an arbitrary \
                 JWKS key."
            )));
        }
        let candidates = |keys: &[Map<String, Value>]| -> Vec<Map<String, Value>> {
            keys.iter()
                .filter(|jwk| {
                    let text = |name: &str| jwk.get(name).and_then(Value::as_str);
                    kid.is_none_or(|kid| text("kid") == Some(kid))
                        && text("kty") == Some(kty)
                        && (kty != "RSA"
                            || text("n").is_some_and(|n| rsa_modulus_bits(n) >= MIN_RSA_BITS))
                        && crv.is_none_or(|crv| text("crv") == Some(crv))
                        && (text("alg") == Some(alg_name)
                            || (kty != "AKP" && !jwk.contains_key("alg")))
                        && jwk.get("use").is_none_or(|_| text("use") == Some("sig"))
                        && jwk.get("key_ops").is_none_or(|ops| {
                            ops.as_array().is_some_and(|ops| {
                                ops.iter().any(|op| op.as_str() == Some("verify"))
                            })
                        })
                })
                .cloned()
                .collect()
        };
        let mut set = candidates(&self.keys(jwks_uri).await?);
        if set.is_empty()
            && kid.is_some()
            && let Some(keys) = self.refetch_for_unknown_kid(jwks_uri).await
        {
            set = candidates(&keys);
        }
        if set.is_empty() {
            let with_kid = kid
                .map(|kid| format!(" with kid \"{}\"", sanitize_provider_text(kid)))
                .unwrap_or_default();
            return Err(IdTokenRejected::new(format!(
                "{label}'s JWKS has no {alg_name} key{with_kid} — the id_token was signed by a key \
                 {label} does not publish."
            )));
        }
        let signing_input = format!("{header_part}.{payload_part}");
        let verified = set.into_iter().find(|jwk| {
            VerifyingKey::from_jwk(key_algorithm, jwk)
                .is_ok_and(|key| key.verify(signing_input.as_bytes(), &signature))
        });
        let Some(key) = verified else {
            return Err(IdTokenRejected::new(format!(
                "{label}'s id_token signature did not verify against its JWKS."
            )));
        };
        Ok((claims, alg_name.to_owned(), key))
    }
}

#[cfg(test)]
pub(crate) mod tests;
