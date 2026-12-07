//! [`AppleProvider`]: Sign in with Apple. Apple looks like OpenID Connect
//! but does not fit [`OidcProvider`](super::OidcProvider): its client secret
//! is a signed ES256 JWT, it takes the client credentials in the token body,
//! and it requires `response_mode=form_post` when `name` or `email` is
//! requested. The connector redeems the code, then verifies the `id_token`
//! signature against Apple's JWKS before trusting its claims.
//!
//! Apple sends the user's name only on the first authorization, in the
//! `form_post` body's `user` field, never in the `id_token`. Capturing it is
//! the callback route's job, since only it sees the form body.

use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use serde_json::{Map, Value};
use udibo_oauth2::clock::{Clock, SystemClock};
use udibo_oauth2::crypto::{PublicKeyAlgorithm, VerifyingKey, base64url_decode_canonical};
use udibo_oauth2::transport::HttpClient;

use super::apple_client_secret::{
    AppleClientSecretFactory, AppleClientSecretOptions, AppleClientSecretSource,
};
use super::shared::{
    AzpPolicy, ID_TOKEN_EXPIRY_LEEWAY, IdTokenClaims, assert_authorization_response_issuer,
    assert_id_token_claims, describe, get, quote_provider_value, read_failed, with_query_params,
};
use super::token_exchange::{TokenExchange, run_token_exchange};
use super::{
    ExternalAuthError, ExternalAuthErrorCode, ExternalAuthorizationUrlInput, ExternalProfile,
    ExternalProfileInput, ExternalProvider,
};

const APPLE_ID: &str = "apple";
const APPLE_ISSUER: &str = "https://appleid.apple.com";
const APPLE_AUTHORIZE_URL: &str = "https://appleid.apple.com/auth/authorize";
const APPLE_TOKEN_URL: &str = "https://appleid.apple.com/auth/token";
const APPLE_JWKS_URL: &str = "https://appleid.apple.com/auth/keys";
const APPLE_JWKS_SOURCE: &str = "Apple's JWKS endpoint";

/// How long a fetched JWKS is reused before it is fetched again.
const JWKS_CACHE_TTL: Duration = Duration::from_secs(60 * 60);

type Jwks = Arc<Vec<Map<String, Value>>>;

const SIGNATURE_NOT_VERIFIED: &str = "Apple id_token signature did not verify against Apple's \
                                      JWKS — the token is forged, corrupted, or signed by an \
                                      unpublished key.";

/// The Sign in with Apple connector (id `apple`, scopes `name email`).
///
/// Any requested scope adds `response_mode=form_post`. The code is
/// redeemed at Apple's token endpoint with the client-secret JWT (by default
/// cached and signed again an hour before it expires), and the `id_token`'s
/// RS256 signature is verified against Apple's published keys before its
/// claims are checked (`iss`, `aud`, `azp`, `exp`, and `nonce` when one was
/// sent). A callback `iss` (RFC 9207) other than `https://appleid.apple.com`
/// is refused before the code is redeemed; Apple does not advertise the
/// parameter, so a callback without one is accepted. `email_verified` is
/// true when Apple's claim is `true` or `"true"`; private-relay addresses are
/// returned as they are, and every claim, `is_private_email` included, stays
/// in [`ExternalProfile::raw`].
///
/// # Examples
///
/// ```no_run
/// use std::sync::Arc;
/// use udibo_oauth2::transport::HttpClient;
/// use udibo_oauth2_identity::external::{
///     AppleClientSecretOptions, AppleProvider, ExternalAuthFlow,
/// };
///
/// # fn example(http: Arc<dyn HttpClient>) -> Result<(), Box<dyn std::error::Error>> {
/// let provider = AppleProvider::new(
///     AppleClientSecretOptions::new(
///         std::env::var("APPLE_TEAM_ID")?,
///         std::env::var("APPLE_KEY_ID")?,
///         "com.example.web",
///         std::env::var("APPLE_PRIVATE_KEY")?,
///     ),
///     http,
/// );
/// let flow = ExternalAuthFlow::new(Arc::new(provider));
/// # Ok(())
/// # }
/// ```
pub struct AppleProvider {
    client_id: String,
    client_secret: Arc<dyn AppleClientSecretSource>,
    default_scopes: Vec<String>,
    http: Arc<dyn HttpClient>,
    clock: Arc<dyn Clock>,
    jwks: Mutex<Option<(Jwks, SystemTime)>>,
}

impl fmt::Debug for AppleProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppleProvider")
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

fn provider_error(message: impl fmt::Display) -> ExternalAuthError {
    ExternalAuthError::new(APPLE_ID, ExternalAuthErrorCode::ProviderError, message)
}

fn token_error_hint(error: Option<&str>) -> String {
    match error {
        None => "Ensure the sign-in requested the \"openid\" flow scopes.",
        Some("invalid_client") => {
            "The client-secret JWT is wrong — check the team id, key id, and Services ID (client \
             id)."
        }
        Some("invalid_grant") => {
            "Apple rejected the code — it expired, was already used, or the redirect URI does \
             not match the Services ID configuration. Ask the user to start again."
        }
        Some(_) => {
            "See Apple's \"Generate and validate tokens\" documentation for the error's meaning."
        }
    }
    .to_owned()
}

fn decode_json(segment: &str, what: &str) -> Result<Map<String, Value>, ExternalAuthError> {
    let fail = |problem: String| {
        provider_error(format!(
            "Apple {what} was not valid base64url JSON ({problem})."
        ))
    };
    let bytes = base64url_decode_canonical(segment).map_err(|error| fail(describe(&error)))?;
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(Value::Object(object)) => Ok(object),
        Ok(_) => Err(fail("not a JSON object".to_owned())),
        Err(error) => Err(fail(describe(&error))),
    }
}

fn is_apple_true(value: Option<&Value>) -> bool {
    matches!(value, Some(Value::Bool(true))) || value.and_then(Value::as_str) == Some("true")
}

fn profile_from_claims(claims: Map<String, Value>) -> Result<ExternalProfile, ExternalAuthError> {
    let subject = claims
        .get("sub")
        .and_then(Value::as_str)
        .filter(|subject| !subject.is_empty())
        .ok_or_else(|| provider_error("Apple id_token is missing the required \"sub\" claim."))?;
    let mut profile = ExternalProfile::new(APPLE_ID, subject);
    profile.email = claims
        .get("email")
        .and_then(Value::as_str)
        .map(str::to_owned);
    profile.email_verified = is_apple_true(claims.get("email_verified"));
    profile.raw = claims;
    Ok(profile)
}

impl AppleProvider {
    /// A connector signing its client secrets from `key` with an
    /// [`AppleClientSecretFactory`]. The Services ID is `key`'s client id,
    /// and `key`'s clock also drives the JWKS cache and the `id_token`
    /// expiry check.
    pub fn new(key: AppleClientSecretOptions, http: Arc<dyn HttpClient>) -> Self {
        let client_id = key.client_id().to_owned();
        let clock = key.clock();
        let key = key.with_provider_id(APPLE_ID);
        Self::with_client_secret(
            client_id,
            Arc::new(AppleClientSecretFactory::new(key)),
            http,
        )
        .with_clock(clock)
    }

    /// A connector for the Services ID `client_id`, taking each exchange's
    /// client secret from `client_secret`.
    pub fn with_client_secret(
        client_id: impl Into<String>,
        client_secret: Arc<dyn AppleClientSecretSource>,
        http: Arc<dyn HttpClient>,
    ) -> Self {
        Self {
            client_id: client_id.into(),
            client_secret,
            default_scopes: vec!["name".to_owned(), "email".to_owned()],
            http,
            clock: Arc::new(SystemClock),
            jwks: Mutex::new(None),
        }
    }

    /// The scopes requested when the caller names none.
    #[must_use]
    pub fn with_scopes(mut self, scopes: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.default_scopes = scopes.into_iter().map(Into::into).collect();
        self
    }

    /// The time source for the JWKS cache and the `id_token` expiry check.
    /// Defaults to [`SystemClock`]; [`new`](Self::new) takes the key's.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    async fn exchange_code(
        &self,
        input: &ExternalProfileInput<'_>,
    ) -> Result<String, ExternalAuthError> {
        let client_secret = self.client_secret.client_secret().await?;
        let result = run_token_exchange(
            self.http.as_ref(),
            TokenExchange {
                provider: APPLE_ID,
                display_name: "Apple",
                endpoint: APPLE_TOKEN_URL,
                form: vec![
                    ("grant_type", "authorization_code"),
                    ("code", input.code),
                    ("redirect_uri", input.redirect_uri),
                    ("client_id", &self.client_id),
                    ("client_secret", &client_secret),
                ],
                required_field: "id_token",
                http_error_hint: "An \"invalid_client\" here means the client-secret JWT is \
                                  wrong — check the team id, key id, and Services ID (client \
                                  id).",
                token_error_hint,
            },
        )
        .await?;
        Ok(result.value)
    }

    fn cached_jwks(&self) -> Option<Jwks> {
        let cache = self
            .jwks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (keys, fetched_at) = cache.as_ref()?;
        let age = self
            .clock
            .now()
            .duration_since(*fetched_at)
            .unwrap_or_default();
        (age < JWKS_CACHE_TTL).then(|| Arc::clone(keys))
    }

    async fn load_jwks(&self, refresh: bool) -> Result<Jwks, ExternalAuthError> {
        if !refresh && let Some(keys) = self.cached_jwks() {
            return Ok(keys);
        }
        let response = get(
            self.http.as_ref(),
            APPLE_JWKS_URL,
            &[("accept", "application/json")],
        )
        .await
        .map_err(|error| read_failed(APPLE_ID, APPLE_JWKS_SOURCE, error))?;
        if !response.status().is_success() {
            return Err(provider_error(format!(
                "Apple's JWKS endpoint responded with HTTP {}.",
                response.status().as_u16()
            )));
        }
        let document: Value = serde_json::from_slice(response.body()).map_err(|error| {
            provider_error(format!(
                "Apple's JWKS endpoint returned invalid JSON ({}).",
                describe(&error)
            ))
            .with_source(error)
        })?;
        let Some(Value::Array(keys)) = document.get("keys") else {
            return Err(provider_error(
                "Apple's JWKS endpoint returned no \"keys\" array.",
            ));
        };
        let keys: Jwks = Arc::new(keys.iter().filter_map(Value::as_object).cloned().collect());
        *self
            .jwks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((Arc::clone(&keys), self.clock.now()));
        Ok(keys)
    }

    /// The JWKS key with `kid`, fetching the JWKS again once when the cached
    /// one has none (Apple rotated its keys).
    async fn verification_key(&self, kid: &str) -> Result<Map<String, Value>, ExternalAuthError> {
        let pick = |keys: &[Map<String, Value>]| {
            keys.iter()
                .find(|key| key.get("kid").and_then(Value::as_str) == Some(kid))
                .cloned()
        };
        if let Some(key) = pick(&self.load_jwks(false).await?) {
            return Ok(key);
        }
        pick(&self.load_jwks(true).await?).ok_or_else(|| {
            provider_error(format!(
                "Apple's JWKS has no key with kid \"{}\" — the id_token was signed by a key \
                 Apple no longer publishes.",
                quote_provider_value(Some(&Value::String(kid.to_owned())))
            ))
        })
    }

    async fn verify_id_token(
        &self,
        id_token: &str,
        expected_nonce: Option<&str>,
    ) -> Result<Map<String, Value>, ExternalAuthError> {
        let parts: Vec<&str> = id_token.split('.').collect();
        let [header, payload, signature] = parts.as_slice() else {
            return Err(provider_error(
                "Apple returned a malformed id_token (expected three segments).",
            ));
        };
        let header_claims = decode_json(header, "id_token header")?;
        let alg = header_claims.get("alg");
        if alg.and_then(Value::as_str) != Some("RS256") {
            return Err(provider_error(format!(
                "Apple id_token is signed with \"{}\", expected RS256.",
                quote_provider_value(alg)
            )));
        }
        let Some(kid) = header_claims
            .get("kid")
            .and_then(Value::as_str)
            .filter(|kid| !kid.is_empty())
        else {
            return Err(provider_error(
                "Apple id_token header has no \"kid\" — refusing to bind it to an arbitrary JWKS \
                 key. Apple always sets \"kid\" on a real token.",
            ));
        };
        let jwk = self.verification_key(kid).await?;
        let key = VerifyingKey::from_jwk(PublicKeyAlgorithm::Rs256, &jwk).map_err(|error| {
            provider_error(format!(
                "Apple's signing key could not be imported ({}).",
                describe(&error)
            ))
            .with_source(error)
        })?;
        let signature = base64url_decode_canonical(signature)
            .map_err(|error| provider_error(SIGNATURE_NOT_VERIFIED).with_source(error))?;
        if !key.verify(format!("{header}.{payload}").as_bytes(), &signature) {
            return Err(provider_error(SIGNATURE_NOT_VERIFIED));
        }
        let claims = decode_json(payload, "id_token payload")?;
        assert_id_token_claims(&IdTokenClaims {
            provider: APPLE_ID,
            claims: &claims,
            issuer: APPLE_ISSUER,
            client_id: &self.client_id,
            expected_nonce,
            azp: AzpPolicy::Conditional,
            leeway: ID_TOKEN_EXPIRY_LEEWAY,
            now: self.clock.now(),
        })?;
        Ok(claims)
    }
}

#[async_trait::async_trait]
impl ExternalProvider for AppleProvider {
    fn id(&self) -> &str {
        APPLE_ID
    }

    fn display_name(&self) -> &str {
        "Apple"
    }

    fn default_scopes(&self) -> &[String] {
        &self.default_scopes
    }

    fn uses_pkce(&self) -> bool {
        false
    }

    fn uses_nonce(&self) -> bool {
        true
    }

    async fn build_authorization_url(
        &self,
        input: ExternalAuthorizationUrlInput<'_>,
    ) -> Result<String, ExternalAuthError> {
        let scope = input.scopes.join(" ");
        let mut params = vec![
            ("response_type", "code"),
            ("client_id", self.client_id.as_str()),
            ("redirect_uri", input.redirect_uri),
            ("scope", scope.as_str()),
            ("state", input.state),
        ];
        if let Some(nonce) = input.nonce.filter(|nonce| !nonce.is_empty()) {
            params.push(("nonce", nonce));
        }
        if !input.scopes.is_empty() {
            params.push(("response_mode", "form_post"));
        }
        with_query_params(APPLE_AUTHORIZE_URL, &params).map_err(|error| {
            ExternalAuthError::new(
                APPLE_ID,
                ExternalAuthErrorCode::Configuration,
                format!("could not build the Apple authorization URL ({error})."),
            )
        })
    }

    async fn fetch_profile(
        &self,
        input: ExternalProfileInput<'_>,
    ) -> Result<ExternalProfile, ExternalAuthError> {
        assert_authorization_response_issuer(APPLE_ID, input.iss, APPLE_ISSUER, false)?;
        let id_token = self.exchange_code(&input).await?;
        let claims = self.verify_id_token(&id_token, input.nonce).await?;
        profile_from_claims(claims)
    }
}

#[cfg(test)]
mod tests;
