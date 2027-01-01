//! Microsoft identity platform v2 sign-in. Only this connector can accept a
//! tenant template, and only for Microsoft's two shared audiences.

use super::{
    ExternalAuthError as Error, ExternalAuthErrorCode as Code, ExternalAuthorizationUrlInput,
    ExternalProfile, ExternalProfileInput, ExternalProvider,
    id_token_keys::{ProviderKeySet, assert_access_token_hash},
    oidc::authorization_url,
    shared::{
        DEFAULT_ID_TOKEN_CLOCK_TOLERANCE, IdTokenClaims, assert_id_token_claims, get,
        is_provider_url,
    },
    token_exchange::{TokenExchange, run_token_exchange},
};
use serde_json::Value;
use std::{sync::Arc, time::Duration};
use udibo_oauth2::{
    client::{DiscoveryCache, MemoryDiscoveryCache},
    clock::{Clock, SystemClock},
    error::{ErrorCode, OAuth2Error},
    models::AuthorizationServerMetadata as Metadata,
    secret::SecretString,
    transport::HttpClient,
};

const ID: &str = "microsoft";
const HOST: &str = "https://login.microsoftonline.com";
const TEMPLATE: &str = "https://login.microsoftonline.com/{tenantid}/v2.0";
const PERSONAL: &str = "9188040d-6c67-4c5b-b112-36a304b66dad";

fn guid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, b)| match index {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

fn issuer(tid: &str) -> String {
    format!("{HOST}/{tid}/v2.0")
}

/// Optional settings for a Microsoft connector.
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct MicrosoftProviderOptions {
    /// Requested scopes. Defaults to openid, email and profile.
    pub scopes: Option<Vec<String>>,
    /// Shared cache. Microsoft documents use a distinct cache key.
    pub discovery_cache: Option<Arc<dyn DiscoveryCache>>,
    /// Time source for token validation and the default caches.
    pub clock: Option<Arc<dyn Clock>>,
    /// Allowed skew when checking ID token timestamps.
    pub clock_tolerance: Option<Duration>,
}

impl MicrosoftProviderOptions {
    /// Use the connector defaults.
    pub fn new() -> Self {
        Self::default()
    }
    /// Set the scopes used when the caller gives none.
    #[must_use]
    pub fn with_scopes(mut self, scopes: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.scopes = Some(scopes.into_iter().map(Into::into).collect());
        self
    }
    /// Share discovery documents across connector instances.
    #[must_use]
    pub fn with_discovery_cache(mut self, cache: Arc<dyn DiscoveryCache>) -> Self {
        self.discovery_cache = Some(cache);
        self
    }
    /// Supply the clock.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = Some(clock);
        self
    }
    /// Set the allowed clock skew for ID tokens.
    #[must_use]
    pub fn with_clock_tolerance(mut self, tolerance: Duration) -> Self {
        self.clock_tolerance = Some(tolerance);
        self
    }
}

/// Microsoft work, school or personal sign-in. The subject is the lowercase
/// directory and object ID pair. An address supplied by a directory is never
/// marked verified, even when the ID token contains `xms_edov`.
pub struct MicrosoftProvider {
    audience: String,
    client_id: String,
    secret: SecretString,
    scopes: Vec<String>,
    cache: Arc<dyn DiscoveryCache>,
    http: Arc<dyn HttpClient>,
    clock: Arc<dyn Clock>,
    tolerance: Duration,
    keys: ProviderKeySet,
}

impl MicrosoftProvider {
    /// Connect to `common`, `organizations`, or a single directory GUID.
    ///
    /// # Errors
    ///
    /// Returns a configuration error for any other audience.
    pub fn new(
        audience: impl Into<String>,
        client_id: impl Into<String>,
        secret: impl Into<SecretString>,
        http: Arc<dyn HttpClient>,
        options: MicrosoftProviderOptions,
    ) -> Result<Self, Error> {
        let audience = audience.into();
        if !matches!(audience.as_str(), "common" | "organizations") && !guid(&audience) {
            return Err(Error::new(
                ID,
                Code::Configuration,
                "audience must be common, organizations or a directory GUID.",
            ));
        }
        let clock = options.clock.unwrap_or_else(|| Arc::new(SystemClock));
        let cache = options
            .discovery_cache
            .unwrap_or_else(|| Arc::new(MemoryDiscoveryCache::new().with_clock(clock.clone())));
        let keys =
            ProviderKeySet::new(ID, "Microsoft", http.clone(), clock.clone()).requiring_kid();
        Ok(Self {
            audience: audience.to_ascii_lowercase(),
            client_id: client_id.into(),
            secret: secret.into(),
            scopes: options
                .scopes
                .unwrap_or_else(|| ["openid", "email", "profile"].map(String::from).into()),
            cache,
            http,
            clock,
            tolerance: options
                .clock_tolerance
                .unwrap_or(DEFAULT_ID_TOKEN_CLOCK_TOLERANCE),
            keys,
        })
    }

    fn allows(&self, tid: &str) -> bool {
        guid(tid)
            && match self.audience.as_str() {
                "common" => true,
                "organizations" => !tid.eq_ignore_ascii_case(PERSONAL),
                directory => tid.eq_ignore_ascii_case(directory),
            }
    }

    async fn discover(&self) -> Result<Arc<Metadata>, Error> {
        let authority = issuer(&self.audience);
        let expected = if guid(&self.audience) {
            authority.as_str()
        } else {
            TEMPLATE
        };
        let validate = |doc: &Metadata| {
            if doc.issuer != expected {
                return Err("Microsoft discovery issuer does not match the configured audience.");
            }
            if !doc
                .authorization_endpoint
                .as_deref()
                .is_some_and(is_provider_url)
            {
                return Err("Invalid Microsoft authorization_endpoint.");
            }
            if !doc.token_endpoint.as_deref().is_some_and(is_provider_url) {
                return Err("Invalid Microsoft token_endpoint.");
            }
            if !doc.jwks_uri.as_deref().is_some_and(is_provider_url) {
                return Err("Invalid Microsoft jwks_uri.");
            }
            Ok(())
        };
        let load = async {
            let failure = || {
                OAuth2Error::new(
                    ErrorCode::Server,
                    "Could not read Microsoft's discovery document.",
                )
            };
            let response = get(
                self.http.as_ref(),
                &format!("{authority}/.well-known/openid-configuration"),
                &[("accept", "application/json")],
            )
            .await
            .map_err(|_| failure())?;
            if !response.status().is_success() {
                return Err(failure());
            }
            // Serde can also decode a struct from a positional array.
            let object: serde_json::Map<String, Value> =
                serde_json::from_slice(response.body()).map_err(|_| failure())?;
            let doc = serde_json::from_value(Value::Object(object)).map_err(|_| failure())?;
            validate(&doc).map_err(|message| OAuth2Error::new(ErrorCode::Server, message))?;
            Ok(doc)
        };
        // A fragment cannot be part of an ordinary OIDC issuer.
        let doc = self
            .cache
            .resolve(&format!("{authority}#microsoft"), Box::pin(load))
            .await
            .map_err(|e| {
                Error::new(
                    ID,
                    Code::Configuration,
                    "Could not load Microsoft's discovery document.",
                )
                .with_source(e)
            })?
            .metadata;
        validate(&doc).map_err(|message| Error::new(ID, Code::Configuration, message))?;
        Ok(doc)
    }
}

#[async_trait::async_trait]
impl ExternalProvider for MicrosoftProvider {
    fn id(&self) -> &str {
        ID
    }
    fn display_name(&self) -> &str {
        "Microsoft"
    }
    fn default_scopes(&self) -> &[String] {
        &self.scopes
    }
    fn uses_pkce(&self) -> bool {
        true
    }
    fn uses_nonce(&self) -> bool {
        true
    }
    async fn build_authorization_url(
        &self,
        input: ExternalAuthorizationUrlInput<'_>,
    ) -> Result<String, Error> {
        let doc = self.discover().await?;
        authorization_url(
            ID,
            &self.client_id,
            doc.authorization_endpoint.as_deref().unwrap_or_default(),
            input,
        )
    }
    async fn fetch_profile(
        &self,
        input: ExternalProfileInput<'_>,
    ) -> Result<ExternalProfile, Error> {
        let doc = self.discover().await?;
        let invalid = || {
            Error::new(
                ID,
                Code::InvalidCallback,
                "The callback issuer does not match this Microsoft sign-in.",
            )
        };
        match input.iss {
            None if doc.authorization_response_iss_parameter_supported == Some(true) => {
                return Err(invalid());
            }
            Some(value)
                if !value
                    .strip_prefix("https://login.microsoftonline.com/")
                    .and_then(|s| s.strip_suffix("/v2.0"))
                    .is_some_and(|tid| self.allows(tid)) =>
            {
                return Err(invalid());
            }
            _ => {}
        }
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", input.code),
            ("redirect_uri", input.redirect_uri),
            ("client_id", self.client_id.as_str()),
            ("client_secret", self.secret.expose_secret()),
        ];
        if let Some(verifier) = input.code_verifier {
            form.push(("code_verifier", verifier));
        }
        let exchange = run_token_exchange(
            self.http.as_ref(),
            TokenExchange {
                provider: ID,
                display_name: "Microsoft",
                endpoint: doc.token_endpoint.as_deref().unwrap_or_default(),
                authorization: None,
                form,
                required_field: "id_token",
                http_error_hint: "Check the client credentials and redirect URI.",
                token_error_hint: |code| {
                    match code {
                        Some("invalid_client") => "Check the Microsoft client credentials.",
                        Some("invalid_grant") => {
                            "Microsoft rejected the code. Start sign-in again."
                        }
                        _ => "Check the openid scope and app registration.",
                    }
                    .to_owned()
                },
            },
        )
        .await?;
        let (claims, key) = self
            .keys
            .verify_with_key(doc.jwks_uri.as_deref().unwrap_or_default(), &exchange.value)
            .await?;
        let text = |name: &str| {
            claims
                .get(name)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        };
        let refused = |reason: &str| Error::new(ID, Code::ProviderError, reason);
        let tid = text("tid")
            .filter(|tid| guid(tid))
            .ok_or_else(|| refused("Missing or invalid Microsoft directory ID."))?;
        let expected = issuer(tid);
        assert_id_token_claims(&IdTokenClaims {
            provider: ID,
            claims: &claims,
            issuer: &expected,
            client_id: &self.client_id,
            expected_nonce: input.nonce,
            azp: Default::default(),
            leeway: self.tolerance,
            now: self.clock.now(),
        })?;
        if !key
            .get("issuer")
            .and_then(Value::as_str)
            .is_some_and(|s| s == TEMPLATE || s == expected)
        {
            return Err(refused(
                "The signing key is not published for the ID token issuer.",
            ));
        }
        if !self.allows(tid) {
            return Err(refused(
                "The configured audience does not allow this directory.",
            ));
        }
        if input.iss.is_some_and(|s| s != expected) {
            return Err(invalid());
        }
        assert_access_token_hash(ID, &claims, &exchange.raw)?;
        let oid = text("oid")
            .filter(|oid| guid(oid))
            .ok_or_else(|| refused("The ID token must have a GUID oid."))?;
        let mut profile = ExternalProfile::new(ID, format!("{tid}:{oid}").to_ascii_lowercase());
        profile.email = text("email").map(str::to_owned);
        profile.name = text("name").map(str::to_owned);
        profile.given_name = text("given_name").map(str::to_owned);
        profile.family_name = text("family_name").map(str::to_owned);
        profile.raw = claims;
        Ok(profile)
    }
}

#[cfg(test)]
mod tests;
