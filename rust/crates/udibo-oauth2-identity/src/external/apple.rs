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
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Map, Value};
use udibo_oauth2::clock::{Clock, SystemClock};
use udibo_oauth2::transport::HttpClient;

use super::apple_client_secret::{
    AppleClientSecretFactory, AppleClientSecretOptions, AppleClientSecretSource,
};
use super::id_token_keys::ProviderKeySet;
use super::oauth2::string_member;
use super::shared::{
    AzpPolicy, DEFAULT_ID_TOKEN_CLOCK_TOLERANCE, IdTokenClaims,
    assert_authorization_response_issuer, assert_id_token_claims, with_query_params,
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
/// The Sign in with Apple connector (id `apple`, scopes `name email`).
///
/// Any requested scope adds `response_mode=form_post`. The code is
/// redeemed at Apple's token endpoint with the client-secret JWT (by default
/// cached and signed again an hour before it expires), and the `id_token`'s
/// RS256 signature is verified against Apple's published keys (an unknown
/// `kid` fetches them again at most once every 30 seconds) before its
/// claims are checked (`iss`, `aud`, `azp`, `exp`, `nbf` and `iat` with
/// 120 seconds of clock tolerance, and `nonce` when one was sent). A callback `iss` (RFC 9207) other than `https://appleid.apple.com`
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
    clock_tolerance: Duration,
    key_set: ProviderKeySet,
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
    profile.email = string_member(&claims, "email");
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
            key_set: ProviderKeySet::new(
                APPLE_ID,
                "Apple",
                Arc::clone(&http),
                Arc::new(SystemClock),
            )
            .with_algorithms(&["RS256"])
            .requiring_kid(),
            http,
            clock: Arc::new(SystemClock),
            clock_tolerance: DEFAULT_ID_TOKEN_CLOCK_TOLERANCE,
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
        self.key_set.set_clock(Arc::clone(&clock));
        self.clock = clock;
        self
    }

    /// The clock tolerance for the `id_token`'s `exp`, `nbf` and `iat`.
    /// Defaults to [`DEFAULT_ID_TOKEN_CLOCK_TOLERANCE`].
    #[must_use]
    pub fn with_clock_tolerance(mut self, tolerance: Duration) -> Self {
        self.clock_tolerance = tolerance;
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
                authorization: None,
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

    async fn verify_id_token(
        &self,
        id_token: &str,
        expected_nonce: Option<&str>,
    ) -> Result<Map<String, Value>, ExternalAuthError> {
        let claims = self.key_set.verify(APPLE_JWKS_URL, id_token).await?;
        assert_id_token_claims(&IdTokenClaims {
            provider: APPLE_ID,
            claims: &claims,
            issuer: APPLE_ISSUER,
            client_id: &self.client_id,
            expected_nonce,
            azp: AzpPolicy::Conditional,
            leeway: self.clock_tolerance,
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
