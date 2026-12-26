//! Signature verification of a provider's ID tokens against its published
//! JWKS, shared by the OpenID Connect and Apple connectors. The keys live in
//! an [`IdTokenKeySet`], which the OpenID Connect connector also hands its
//! internal client, so one JWKS fetch serves both.

use std::sync::Arc;

use serde_json::{Map, Value};
use udibo_oauth2::client::IdTokenKeySet;
use udibo_oauth2::clock::Clock;
use udibo_oauth2::crypto::{HashAlgorithm, base64url_encode, digest, timing_safe_equal_string};
use udibo_oauth2::transport::HttpClient;

use super::{ExternalAuthError, ExternalAuthErrorCode};

/// One provider's JWKS, with refusals reported as that provider's
/// `provider_error`.
pub(crate) struct ProviderKeySet {
    provider: String,
    label: String,
    algorithms: &'static [&'static str],
    require_kid: bool,
    http: Arc<dyn HttpClient>,
    clock: Arc<dyn Clock>,
    keys: Arc<IdTokenKeySet>,
}

impl ProviderKeySet {
    pub(crate) fn new(
        provider: impl Into<String>,
        label: impl Into<String>,
        http: Arc<dyn HttpClient>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let mut set = Self {
            provider: provider.into(),
            label: label.into(),
            algorithms: udibo_oauth2::client::DEFAULT_ID_TOKEN_ALGORITHMS,
            require_kid: false,
            keys: Arc::new(IdTokenKeySet::new(Arc::clone(&http))),
            http,
            clock,
        };
        set.rebuild();
        set
    }

    fn rebuild(&mut self) {
        let base = IdTokenKeySet::new(Arc::clone(&self.http))
            .with_label(self.label.clone())
            .with_clock(Arc::clone(&self.clock));
        let base = if self.require_kid {
            base.requiring_kid()
        } else {
            base
        };
        if let Ok(keys) = base.with_algorithms(self.algorithms) {
            self.keys = Arc::new(keys);
        }
    }

    /// Accepts only `algorithms`, each one
    /// [`SUPPORTED_ID_TOKEN_ALGORITHMS`](udibo_oauth2::client::SUPPORTED_ID_TOKEN_ALGORITHMS)
    /// names.
    pub(crate) fn with_algorithms(mut self, algorithms: &'static [&'static str]) -> Self {
        debug_assert!(
            algorithms
                .iter()
                .all(|alg| udibo_oauth2::client::SUPPORTED_ID_TOKEN_ALGORITHMS.contains(alg))
        );
        self.algorithms = algorithms;
        self.rebuild();
        self
    }

    /// Refuses a token whose header has no `kid`.
    pub(crate) fn requiring_kid(mut self) -> Self {
        self.require_kid = true;
        self.rebuild();
        self
    }

    /// Starts again with an empty cache on `clock`.
    pub(crate) fn set_clock(&mut self, clock: Arc<dyn Clock>) {
        self.clock = clock;
        self.rebuild();
    }

    /// The key set, to share with a client verifying the same provider's
    /// tokens.
    pub(crate) fn shared(&self) -> Arc<IdTokenKeySet> {
        Arc::clone(&self.keys)
    }

    /// The claims of `id_token` once its signature verifies against the
    /// JWKS at `jwks_uri`, cached as [`IdTokenKeySet`] describes.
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
        self.verify_with_key(jwks_uri, id_token)
            .await
            .map(|(claims, _)| claims)
    }

    pub(super) async fn verify_with_key(
        &self,
        jwks_uri: &str,
        id_token: &str,
    ) -> Result<(Map<String, Value>, Map<String, Value>), ExternalAuthError> {
        match self.keys.verify_with_key(Some(jwks_uri), id_token).await {
            Ok(result) => Ok(result),
            Err(rejected) => Err(ExternalAuthError::new(
                &self.provider,
                ExternalAuthErrorCode::ProviderError,
                rejected.message().to_owned(),
            )
            .with_source(rejected)),
        }
    }
}

/// The `at_hash` an access token gives under a SHA-256 algorithm: the left
/// half of its SHA-256 digest, base64url (OpenID Connect Core 1.0 §3.1.3.6).
pub(crate) fn access_token_hash(access_token: &str) -> String {
    let mut digest = digest(HashAlgorithm::Sha256, access_token.as_bytes());
    digest.truncate(digest.len() / 2);
    base64url_encode(&digest)
}

pub(super) fn assert_access_token_hash(
    provider: &str,
    claims: &Map<String, Value>,
    response: &Map<String, Value>,
) -> Result<(), ExternalAuthError> {
    if let Some(at_hash) = claims.get("at_hash") {
        let matches = at_hash.as_str().is_some_and(|at_hash| {
            response
                .get("access_token")
                .and_then(Value::as_str)
                .is_some_and(|token| timing_safe_equal_string(at_hash, &access_token_hash(token)))
        });
        if !matches {
            return Err(ExternalAuthError::new(
                provider,
                ExternalAuthErrorCode::ProviderError,
                "id_token \"at_hash\" does not match the access token it came with (OpenID \
                     Connect Core §3.1.3.8)."
                    .to_owned(),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
