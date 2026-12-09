//! Signature verification of a provider's ID tokens against its published
//! JWKS, shared by the OpenID Connect and Apple connectors.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use futures_util::lock::Mutex as AsyncMutex;
use serde_json::{Map, Value};
use udibo_oauth2::clock::Clock;
use udibo_oauth2::crypto::{
    HashAlgorithm, PublicKeyAlgorithm, VerifyingKey, base64url_decode_canonical, base64url_encode,
    digest,
};
use udibo_oauth2::transport::{HttpClient, HttpLimits};

use super::shared::{
    PROVIDER_REQUEST_TIMEOUT, describe, get_limited, quote_provider_value, read_failed,
};
use super::{ExternalAuthError, ExternalAuthErrorCode};

/// How long a fetched JWKS is reused before it is fetched again.
pub(crate) const ID_TOKEN_JWKS_TTL: Duration = Duration::from_secs(60 * 60);

/// The shortest time between two JWKS fetches caused by an ID token whose
/// `kid` the cached set lacks, so a stream of unknown kids cannot turn every
/// sign-in into a fetch.
pub(crate) const UNKNOWN_KID_REFETCH_INTERVAL: Duration = Duration::from_secs(30);

/// The most JWKS bytes read from a provider (`max_key_set_bytes` in
/// `spec/defaults.yaml`).
pub(crate) const MAX_JWKS_BYTES: usize = 256 * 1024;

/// The most keys a provider's JWKS may hold.
pub(crate) const MAX_JWKS_KEYS: usize = 128;

/// The smallest RSA modulus, in bits, a published key may have.
const MIN_RSA_BITS: usize = 2048;

/// The ID token algorithms the OpenID Connect connector verifies.
pub(crate) const DEFAULT_ID_TOKEN_ALGORITHMS: &[&str] = &["ES256", "RS256"];

type Jwks = Arc<Vec<Map<String, Value>>>;

#[derive(Default)]
struct KeyCache {
    keys: Option<(Jwks, SystemTime)>,
    /// When the last fetch started, successful or not.
    attempted: Option<SystemTime>,
    /// Whether the last fetch failed.
    failed: bool,
    /// Counts finished fetches, so a caller that waited for another
    /// caller's fetch uses its outcome instead of fetching again.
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
        _ => None,
    }
}

/// One provider's JWKS, cached for [`ID_TOKEN_JWKS_TTL`]. A token whose
/// `kid` the cached set lacks fetches the set again, at most once every
/// [`UNKNOWN_KID_REFETCH_INTERVAL`]; a token the set still cannot verify is
/// refused. Concurrent callers share one fetch. A failed fetch refuses the
/// token, leaves the cached set as it was, and is not retried for
/// [`UNKNOWN_KID_REFETCH_INTERVAL`].
pub(crate) struct ProviderKeySet {
    provider: String,
    label: String,
    algorithms: &'static [&'static str],
    require_kid: bool,
    http: Arc<dyn HttpClient>,
    clock: Arc<dyn Clock>,
    cache: Mutex<KeyCache>,
    fetching: AsyncMutex<()>,
}

impl ProviderKeySet {
    pub(crate) fn new(
        provider: impl Into<String>,
        label: impl Into<String>,
        http: Arc<dyn HttpClient>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            provider: provider.into(),
            label: label.into(),
            algorithms: DEFAULT_ID_TOKEN_ALGORITHMS,
            require_kid: false,
            http,
            clock,
            cache: Mutex::new(KeyCache::default()),
            fetching: AsyncMutex::new(()),
        }
    }

    /// Accepts only `algorithms`, each one [`algorithm`] knows.
    pub(crate) fn with_algorithms(mut self, algorithms: &'static [&'static str]) -> Self {
        debug_assert!(algorithms.iter().all(|alg| algorithm(alg).is_some()));
        self.algorithms = algorithms;
        self
    }

    /// Refuses a token whose header has no `kid`.
    pub(crate) fn requiring_kid(mut self) -> Self {
        self.require_kid = true;
        self
    }

    pub(crate) fn set_clock(&mut self, clock: Arc<dyn Clock>) {
        self.clock = clock;
    }

    fn fail(&self, message: impl std::fmt::Display) -> ExternalAuthError {
        ExternalAuthError::new(
            &self.provider,
            ExternalAuthErrorCode::ProviderError,
            message,
        )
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

    fn unavailable(&self) -> ExternalAuthError {
        self.fail(format!(
            "{}'s JWKS endpoint failed less than {}s ago; not asking again yet.",
            self.label,
            UNKNOWN_KID_REFETCH_INTERVAL.as_secs()
        ))
    }

    async fn download(&self, jwks_uri: &str) -> Result<Jwks, ExternalAuthError> {
        let source = format!("{}'s JWKS endpoint", self.label);
        let response = get_limited(
            self.http.as_ref(),
            jwks_uri,
            &[("accept", "application/json")],
            HttpLimits::new(PROVIDER_REQUEST_TIMEOUT, MAX_JWKS_BYTES),
        )
        .await
        .map_err(|error| read_failed(&self.provider, &source, error))?;
        if !response.status().is_success() {
            return Err(self.fail(format!(
                "{source} responded with HTTP {}.",
                response.status().as_u16()
            )));
        }
        let document: Value = serde_json::from_slice(response.body()).map_err(|error| {
            self.fail(format!(
                "{source} returned invalid JSON ({}).",
                describe(&error)
            ))
            .with_source(error)
        })?;
        let Some(Value::Array(keys)) = document.get("keys") else {
            return Err(self.fail(format!("{source} returned no \"keys\" array.")));
        };
        if keys.len() > MAX_JWKS_KEYS {
            return Err(self.fail(format!("{source} returned more than {MAX_JWKS_KEYS} keys.")));
        }
        Ok(Arc::new(
            keys.iter().filter_map(Value::as_object).cloned().collect(),
        ))
    }

    /// Fetches the set unless another caller finished a fetch since
    /// `seen`, in which case that fetch's outcome is used.
    async fn fetch(&self, jwks_uri: &str, seen: u64) -> Result<Jwks, ExternalAuthError> {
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
        match outcome {
            Ok(keys) => {
                state.keys = Some((Arc::clone(&keys), started));
                Ok(keys)
            }
            Err(error) => Err(error),
        }
    }

    async fn keys(&self, jwks_uri: &str) -> Result<Jwks, ExternalAuthError> {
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

    /// Fetches the set again for a `kid` it lacks, unless a fetch started
    /// within [`UNKNOWN_KID_REFETCH_INTERVAL`].
    async fn refetch_for_unknown_kid(&self, jwks_uri: &str) -> Option<Jwks> {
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
    ) -> Result<Map<String, Value>, ExternalAuthError> {
        let malformed = || {
            self.fail(format!(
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

    /// The claims of `id_token` once its signature verifies against the
    /// JWKS at `jwks_uri`.
    ///
    /// # Errors
    ///
    /// `provider_error` when the token is malformed, uses an algorithm not
    /// accepted, has a `crit` header, does not verify, or the JWKS cannot be
    /// fetched.
    pub(crate) async fn verify(
        &self,
        jwks_uri: &str,
        id_token: &str,
    ) -> Result<Map<String, Value>, ExternalAuthError> {
        let label = &self.label;
        let parts: Vec<&str> = id_token.split('.').collect();
        let [header_part, payload_part, signature_part] = parts.as_slice() else {
            return Err(self.fail(format!("{label} returned a malformed id_token.")));
        };
        let header = self.decode_segment(header_part, "header")?;
        let claims = self.decode_segment(payload_part, "payload")?;
        let signature = base64url_decode_canonical(signature_part)
            .ok()
            .filter(|signature| !signature.is_empty())
            .ok_or_else(|| {
                self.fail(format!(
                    "{label} returned an id_token with a malformed signature."
                ))
            })?;
        let alg = header.get("alg");
        let Some((alg_name, (key_algorithm, kty, crv))) = alg
            .and_then(Value::as_str)
            .filter(|alg| self.algorithms.contains(alg))
            .and_then(|alg| algorithm(alg).map(|spec| (alg, spec)))
        else {
            return Err(self.fail(format!(
                "{label}'s id_token is signed with \"{}\", which is not one of {}.",
                quote_provider_value(alg),
                self.algorithms.join(", ")
            )));
        };
        if header.contains_key("crit") {
            return Err(self.fail(format!(
                "{label}'s id_token has a \"crit\" header, which is refused."
            )));
        }
        if let Some(typ) = header.get("typ")
            && !typ.as_str().is_some_and(|typ| {
                typ.eq_ignore_ascii_case("JWT") || typ.eq_ignore_ascii_case("application/jwt")
            })
        {
            return Err(self.fail(format!(
                "{label}'s id_token has typ \"{}\"; an ID token's typ, when present, is JWT.",
                quote_provider_value(Some(typ))
            )));
        }
        let kid = match header.get("kid") {
            None => None,
            Some(Value::String(kid)) if kid.is_empty() && self.require_kid => None,
            Some(Value::String(kid)) => Some(kid.as_str()),
            Some(_) => {
                return Err(self.fail(format!(
                    "{label}'s id_token has a \"kid\" that is not a string."
                )));
            }
        };
        if self.require_kid && kid.is_none() {
            return Err(self.fail(format!(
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
                        && jwk.get("alg").is_none_or(|_| text("alg") == Some(alg_name))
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
                .map(|kid| {
                    format!(
                        " with kid \"{}\"",
                        quote_provider_value(Some(&Value::String(kid.to_owned())))
                    )
                })
                .unwrap_or_default();
            return Err(self.fail(format!(
                "{label}'s JWKS has no {alg_name} key{with_kid} — the id_token was signed by a key \
                 {label} does not publish."
            )));
        }
        let signing_input = format!("{header_part}.{payload_part}");
        let verified = set.iter().any(|jwk| {
            VerifyingKey::from_jwk(key_algorithm, jwk)
                .is_ok_and(|key| key.verify(signing_input.as_bytes(), &signature))
        });
        if !verified {
            return Err(self.fail(format!(
                "{label}'s id_token signature did not verify against its JWKS."
            )));
        }
        Ok(claims)
    }
}

/// The `at_hash` an access token gives under a SHA-256 algorithm: the left
/// half of its SHA-256 digest, base64url (OpenID Connect Core 1.0 §3.1.3.6).
pub(crate) fn access_token_hash(access_token: &str) -> String {
    let mut digest = digest(HashAlgorithm::Sha256, access_token.as_bytes());
    digest.truncate(digest.len() / 2);
    base64url_encode(&digest)
}

#[cfg(test)]
mod tests;
