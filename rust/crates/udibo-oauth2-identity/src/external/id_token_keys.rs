//! Signature verification of a provider's ID tokens against its published
//! JWKS, shared by the OpenID Connect and Apple connectors.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use serde_json::{Map, Value};
use udibo_oauth2::clock::Clock;
use udibo_oauth2::crypto::{
    HashAlgorithm, PublicKeyAlgorithm, VerifyingKey, base64url_decode_canonical, base64url_encode,
    digest,
};
use udibo_oauth2::transport::HttpClient;

use super::shared::{describe, get, quote_provider_value, read_failed};
use super::{ExternalAuthError, ExternalAuthErrorCode};

/// How long a fetched JWKS is reused before it is fetched again.
pub(crate) const ID_TOKEN_JWKS_TTL: Duration = Duration::from_secs(60 * 60);

/// The shortest time between two JWKS fetches caused by an ID token whose
/// `kid` the cached set lacks, so a stream of unknown kids cannot turn every
/// sign-in into a fetch.
pub(crate) const UNKNOWN_KID_REFETCH_INTERVAL: Duration = Duration::from_secs(30);

/// The ID token algorithms the OpenID Connect connector verifies.
pub(crate) const DEFAULT_ID_TOKEN_ALGORITHMS: &[&str] = &["ES256", "RS256"];

type Jwks = Arc<Vec<Map<String, Value>>>;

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
/// refused.
pub(crate) struct ProviderKeySet {
    provider: String,
    label: String,
    algorithms: &'static [&'static str],
    require_kid: bool,
    http: Arc<dyn HttpClient>,
    clock: Arc<dyn Clock>,
    cache: Mutex<Option<(Jwks, SystemTime)>>,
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
            cache: Mutex::new(None),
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

    fn cached(&self) -> Option<(Jwks, SystemTime)> {
        self.cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    async fn fetch(&self, jwks_uri: &str) -> Result<Jwks, ExternalAuthError> {
        let source = format!("{}'s JWKS endpoint", self.label);
        let response = get(
            self.http.as_ref(),
            jwks_uri,
            &[("accept", "application/json")],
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
        let keys: Jwks = Arc::new(keys.iter().filter_map(Value::as_object).cloned().collect());
        *self.cache.lock().unwrap_or_else(PoisonError::into_inner) =
            Some((Arc::clone(&keys), self.clock.now()));
        Ok(keys)
    }

    async fn keys(&self, jwks_uri: &str) -> Result<Jwks, ExternalAuthError> {
        if let Some((keys, fetched_at)) = self.cached()
            && self.age(fetched_at) < ID_TOKEN_JWKS_TTL
        {
            return Ok(keys);
        }
        self.fetch(jwks_uri).await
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
            && self
                .cached()
                .is_some_and(|(_, fetched_at)| self.age(fetched_at) >= UNKNOWN_KID_REFETCH_INTERVAL)
        {
            set = candidates(&self.fetch(jwks_uri).await?);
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
