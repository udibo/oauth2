//! [`OidcProvider`]: a generic OpenID Connect connector over discovery,
//! redeeming the code through `DirectClient` and verifying the ID token
//! against the provider's JWKS.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use serde_json::{Map, Value};
use udibo_oauth2::basic_auth::encode_basic_auth;
use udibo_oauth2::client::{
    AuthRequestRecord, AuthRequestStorage, DirectClient, DirectClientOptions, DiscoveryCache,
    ExchangeOptions, IdTokenRejected, IdTokenRejectedKind, MemoryAuthRequestStorage,
    TokenEndpointAuthMethod,
};
use udibo_oauth2::clock::{Clock, SystemClock};
use udibo_oauth2::crypto::random_token;
use udibo_oauth2::error::{ErrorCode, OAuth2Error};
use udibo_oauth2::models::AuthorizationServerMetadata;
use udibo_oauth2::pkce::generate_code_challenge;
use udibo_oauth2::secret::SecretString;
use udibo_oauth2::transport::{HttpClient, HttpError, HttpLimits};

use super::id_token_keys::{ProviderKeySet, assert_access_token_hash};
use super::oauth2::string_member;
use super::shared::{
    AzpPolicy, DEFAULT_ID_TOKEN_CLOCK_TOLERANCE, IdTokenClaims, SentCredentials,
    assert_authorization_response_issuer, assert_id_token_claims, describe, describe_oauth2_error,
    describe_oauth2_error_without, get, is_provider_url, sanitize_provider_text,
    strip_trailing_slash, with_query_params,
};
use super::{
    ExternalAuthError, ExternalAuthErrorCode, ExternalAuthorizationUrlInput, ExternalProfile,
    ExternalProfileInput, ExternalProvider,
};

/// Refuses any URL that is not `https` (or `http` on a loopback host), and
/// any redirect, before the provider's answer reaches `DirectClient`.
struct SecureOnly {
    id: String,
    inner: Arc<dyn HttpClient>,
}

#[async_trait::async_trait]
impl HttpClient for SecureOnly {
    async fn send(
        &self,
        request: http::Request<Bytes>,
        limits: HttpLimits,
    ) -> Result<http::Response<Bytes>, HttpError> {
        if let Err(error) = assert_secure_url(&self.id, &request.uri().to_string()) {
            return Err(HttpError::Refused {
                reason: error.message().to_owned(),
            });
        }
        let response = self.inner.send(request, limits).await?;
        if response.status().is_redirection() {
            return Err(HttpError::Refused {
                reason: format!(
                    "the provider answered with a redirect (HTTP {}), which this connector does \
                     not follow",
                    response.status().as_u16()
                ),
            });
        }
        Ok(response)
    }
}

fn assert_secure_url(id: &str, url: &str) -> Result<(), ExternalAuthError> {
    if url::Url::parse(url).is_err() {
        return Err(ExternalAuthError::new(
            id,
            ExternalAuthErrorCode::Configuration,
            format!("issuer \"{url}\" is not a valid absolute URL."),
        ));
    }
    if is_provider_url(url) {
        return Ok(());
    }
    Err(ExternalAuthError::new(
        id,
        ExternalAuthErrorCode::Configuration,
        format!(
            "issuer \"{url}\" must use https, without user information or a fragment — \
             discovery, the token exchange and the JWKS all depend on TLS. Only localhost, \
             127.0.0.1 and [::1] may use http, for development."
        ),
    ))
}

fn token_exchange_hint(error: &OAuth2Error) -> &'static str {
    match error.code() {
        ErrorCode::InvalidClient => {
            "The provider rejected the client credentials — check clientId and clientSecret \
             against the provider's app registration."
        }
        ErrorCode::InvalidGrant => {
            "The provider rejected the code — most often the redirectUri does not exactly match \
             the URI registered with the provider, or the code expired or was already used."
        }
        _ => {
            "Check the provider's app registration (client credentials and redirect URI) if \
             this persists."
        }
    }
}

/// A generic OpenID Connect connector (id `oidc`, scopes
/// `openid email profile`, PKCE and nonce). The issuer must be `https`
/// (`http` only on localhost); every request it sends must be too, and no
/// redirect is followed.
///
/// The ID token's signature is verified against the discovered `jwks_uri`
/// (ES256 or RS256; an unsecured token is refused, and a JWKS that cannot be
/// fetched refuses the sign-in), then `iss`, `aud`, `azp`, `exp`, `nbf`,
/// `iat` (with [`OidcProviderOptions::clock_tolerance`]), `nonce` and, when
/// present, `at_hash` are checked.
///
/// UserInfo claims are merged over the ID token's, except its protocol
/// claims. A UserInfo response for another `sub` refuses the sign-in; a
/// failed UserInfo read keeps the ID token's claims. `email` and
/// `email_verified` come from one source as a pair: a UserInfo address wins,
/// and is verified only if UserInfo itself says `email_verified: true`.
pub struct OidcProvider {
    id: String,
    display_name: String,
    issuer: String,
    client_id: String,
    client_secret: Option<SecretString>,
    default_scopes: Vec<String>,
    azp: AzpPolicy,
    clock_tolerance: Duration,
    clock: Arc<dyn Clock>,
    http: Arc<dyn HttpClient>,
    key_set: ProviderKeySet,
    auth_requests: Arc<MemoryAuthRequestStorage>,
    client: DirectClient,
}

impl fmt::Debug for OidcProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcProvider")
            .field("id", &self.id)
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

/// The optional settings of an [`OidcProvider`].
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct OidcProviderOptions {
    /// The id used in profiles and errors; defaults to `oidc`.
    pub id: Option<String>,
    /// The name used in messages; defaults to `OpenID Connect`.
    pub display_name: Option<String>,
    /// The client secret; without one the client is public.
    pub client_secret: Option<SecretString>,
    /// How the client secret reaches the token endpoint; an HTTP Basic
    /// header unless set. Needs a `client_secret`.
    pub token_endpoint_auth_method: Option<TokenEndpointAuthMethod>,
    /// The scopes requested when the caller names none.
    pub scopes: Option<Vec<String>>,
    /// How the ID token's `azp` is checked.
    pub azp: AzpPolicy,
    /// A discovery cache shared by connectors built per request.
    pub discovery_cache: Option<Arc<dyn DiscoveryCache>>,
    /// The time source for ID token expiry.
    pub clock: Option<Arc<dyn Clock>>,
    /// The clock tolerance for the ID token's `exp`, `nbf` and `iat`;
    /// defaults to [`DEFAULT_ID_TOKEN_CLOCK_TOLERANCE`].
    pub clock_tolerance: Option<Duration>,
}

impl fmt::Debug for OidcProviderOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcProviderOptions")
            .field("id", &self.id)
            .field("scopes", &self.scopes)
            .field("azp", &self.azp)
            .finish_non_exhaustive()
    }
}

impl OidcProviderOptions {
    /// No optional settings.
    pub fn new() -> Self {
        Self::default()
    }

    /// The connector id.
    #[must_use]
    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        self.id = Some(id.into());
        self
    }

    /// The display name.
    #[must_use]
    pub fn with_display_name(mut self, name: impl Into<String>) -> Self {
        self.display_name = Some(name.into());
        self
    }

    /// The client secret.
    #[must_use]
    pub fn with_client_secret(mut self, secret: impl Into<SecretString>) -> Self {
        self.client_secret = Some(secret.into());
        self
    }

    /// How the client secret reaches the token endpoint: pass
    /// [`TokenEndpointAuthMethod::ClientSecretPost`] for a provider that
    /// refuses HTTP Basic. Without a client secret [`OidcProvider::new`]
    /// refuses it.
    #[must_use]
    pub fn with_token_endpoint_auth_method(mut self, method: TokenEndpointAuthMethod) -> Self {
        self.token_endpoint_auth_method = Some(method);
        self
    }

    /// The default scopes.
    #[must_use]
    pub fn with_scopes(mut self, scopes: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.scopes = Some(scopes.into_iter().map(Into::into).collect());
        self
    }

    /// The `azp` policy.
    #[must_use]
    pub fn with_azp(mut self, azp: AzpPolicy) -> Self {
        self.azp = azp;
        self
    }

    /// A shared discovery cache.
    #[must_use]
    pub fn with_discovery_cache(mut self, cache: Arc<dyn DiscoveryCache>) -> Self {
        self.discovery_cache = Some(cache);
        self
    }

    /// The time source.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = Some(clock);
        self
    }

    /// The ID token clock tolerance.
    #[must_use]
    pub fn with_clock_tolerance(mut self, tolerance: Duration) -> Self {
        self.clock_tolerance = Some(tolerance);
        self
    }
}

impl OidcProvider {
    /// A connector for `issuer` as `client_id`.
    ///
    /// # Errors
    ///
    /// `configuration` when the issuer is not an absolute `https` URL
    /// (`http` only on localhost), or when a token endpoint auth method is
    /// named without a client secret.
    pub fn new(
        issuer: impl Into<String>,
        client_id: impl Into<String>,
        http: Arc<dyn HttpClient>,
        options: OidcProviderOptions,
    ) -> Result<Self, ExternalAuthError> {
        let issuer = issuer.into();
        let client_id = client_id.into();
        let id = options.id.unwrap_or_else(|| "oidc".to_owned());
        assert_secure_url(&id, &issuer)?;
        let clock = options.clock.unwrap_or_else(|| Arc::new(SystemClock));
        let secure: Arc<dyn HttpClient> = Arc::new(SecureOnly {
            id: id.clone(),
            inner: http,
        });
        let auth_requests =
            Arc::new(MemoryAuthRequestStorage::new().with_clock(Arc::clone(&clock)));
        let clock_tolerance = options
            .clock_tolerance
            .unwrap_or(DEFAULT_ID_TOKEN_CLOCK_TOLERANCE);
        let key_set = ProviderKeySet::new(
            id.clone(),
            format!("issuer \"{issuer}\""),
            Arc::clone(&secure),
            Arc::clone(&clock),
        );
        let mut client_options = DirectClientOptions::new(client_id.clone(), Arc::clone(&secure))
            .with_issuer(issuer.clone())
            .with_auth_request_storage(auth_requests.clone())
            .with_clock(Arc::clone(&clock))
            .with_id_token_keys(key_set.shared())
            .with_id_token_azp(options.azp)
            .with_id_token_clock_tolerance(clock_tolerance);
        if let Some(secret) = options.client_secret.clone() {
            client_options = client_options.with_client_secret(secret);
        }
        if let Some(method) = options.token_endpoint_auth_method {
            client_options = client_options.with_token_endpoint_auth_method(method);
        }
        if let Some(cache) = options.discovery_cache {
            client_options = client_options.with_discovery_cache(cache);
        }
        let client = DirectClient::new(client_options).map_err(|error| {
            ExternalAuthError::new(
                &id,
                ExternalAuthErrorCode::Configuration,
                format!(
                    "could not build the OpenID Connect client ({}).",
                    describe_oauth2_error(&error)
                ),
            )
            .with_source(error)
        })?;
        Ok(Self {
            display_name: options
                .display_name
                .unwrap_or_else(|| "OpenID Connect".to_owned()),
            default_scopes: options.scopes.unwrap_or_else(|| {
                vec![
                    "openid".to_owned(),
                    "email".to_owned(),
                    "profile".to_owned(),
                ]
            }),
            azp: options.azp,
            clock_tolerance,
            key_set,
            id,
            issuer,
            client_id,
            client_secret: options.client_secret,
            clock,
            http: secure,
            auth_requests,
            client,
        })
    }

    fn fail(&self, code: ExternalAuthErrorCode, message: String) -> ExternalAuthError {
        ExternalAuthError::new(&self.id, code, message)
    }

    async fn discover(&self) -> Result<Arc<AuthorizationServerMetadata>, ExternalAuthError> {
        let metadata = self.client.discover().await.map_err(|error| {
            self.fail(
                ExternalAuthErrorCode::Configuration,
                format!(
                    "OIDC discovery failed for issuer \"{}\" ({}). Check that the issuer URL is \
                     correct and serves \"{}/.well-known/openid-configuration\".",
                    self.issuer,
                    describe_oauth2_error(&error),
                    strip_trailing_slash(&self.issuer)
                ),
            )
            .with_source(error)
        })?;
        if strip_trailing_slash(&metadata.issuer) != strip_trailing_slash(&self.issuer) {
            return Err(self.fail(
                ExternalAuthErrorCode::Configuration,
                format!(
                    "discovery document \"issuer\" is \"{}\" but the configured issuer is \"{}\" \
                     — OpenID Connect Discovery §4.3 / RFC 8414 §3.3 require them to be \
                     identical. The configured issuer likely points at a proxy or the wrong \
                     tenant.",
                    sanitize_provider_text(&metadata.issuer),
                    self.issuer
                ),
            ));
        }
        for endpoint in [
            &metadata.authorization_endpoint,
            &metadata.token_endpoint,
            &metadata.userinfo_endpoint,
            &metadata.jwks_uri,
        ]
        .into_iter()
        .flatten()
        {
            assert_secure_url(&self.id, endpoint)?;
        }
        Ok(metadata)
    }

    async fn exchange_code(
        &self,
        input: &ExternalProfileInput<'_>,
    ) -> Result<Map<String, Value>, ExternalAuthError> {
        let key = random_token(32);
        let record = AuthRequestRecord::new(
            input.code_verifier.unwrap_or_default().to_owned(),
            self.clock.now(),
        );
        self.auth_requests
            .set(&key, record)
            .await
            .map_err(|error| {
                self.fail(
                    ExternalAuthErrorCode::ProviderError,
                    describe_oauth2_error(&OAuth2Error::from(error)),
                )
            })?;
        let result = self
            .client
            .exchange_authorization_code(
                input.code,
                &key,
                &ExchangeOptions::new().with_redirect_uri(input.redirect_uri),
            )
            .await;
        let _ = self.auth_requests.delete(&key).await;
        result.map(|exchanged| exchanged.raw).map_err(|error| {
            if let Some(rejected) = std::error::Error::source(&error)
                .and_then(|source| source.downcast_ref::<IdTokenRejected>())
            {
                if rejected.kind() == IdTokenRejectedKind::NoKeySource {
                    return self.missing_jwks_uri().with_source(error);
                }
                return self
                    .fail(
                        ExternalAuthErrorCode::ProviderError,
                        rejected.message().to_owned(),
                    )
                    .with_source(error);
            }
            let described = describe_oauth2_error_without(&error, &self.sent_credentials(input));
            let failure = self.fail(
                ExternalAuthErrorCode::ProviderError,
                format!(
                    "token exchange failed ({described}). {}",
                    token_exchange_hint(&error)
                ),
            );
            if described == describe_oauth2_error(&error) {
                failure.with_source(error)
            } else {
                // The source quotes the provider's answer as it came.
                failure
            }
        })
    }

    fn sent_credentials(&self, input: &ExternalProfileInput<'_>) -> SentCredentials {
        let mut sent = SentCredentials::default();
        if let Some(secret) = &self.client_secret {
            sent.add_basic(&encode_basic_auth(&self.client_id, secret.expose_secret()));
        }
        sent.add(input.code);
        sent.add(input.code_verifier.unwrap_or_default());
        sent
    }

    fn missing_jwks_uri(&self) -> ExternalAuthError {
        self.fail(
            ExternalAuthErrorCode::Configuration,
            format!(
                "issuer \"{}\" metadata does not advertise a jwks_uri, so its id_token \
                 signatures cannot be verified.",
                self.issuer
            ),
        )
    }

    async fn validate_id_token(
        &self,
        response: &Map<String, Value>,
        metadata: &AuthorizationServerMetadata,
        expected_nonce: Option<&str>,
    ) -> Result<Map<String, Value>, ExternalAuthError> {
        let Some(id_token) = response
            .get("id_token")
            .and_then(Value::as_str)
            .filter(|token| !token.is_empty())
        else {
            return Err(self.fail(
                ExternalAuthErrorCode::ProviderError,
                format!(
                    "token response contained no id_token. Ensure the \"openid\" scope is \
                     requested and that issuer \"{}\" is an OpenID Connect provider (for plain \
                     OAuth2 providers, implement ExternalProvider directly).",
                    self.issuer
                ),
            ));
        };
        let Some(jwks_uri) = metadata.jwks_uri.as_deref() else {
            return Err(self.missing_jwks_uri());
        };
        let claims = self.key_set.verify(jwks_uri, id_token).await?;
        assert_id_token_claims(&IdTokenClaims {
            provider: &self.id,
            claims: &claims,
            issuer: &metadata.issuer,
            client_id: &self.client_id,
            expected_nonce,
            azp: self.azp,
            leeway: self.clock_tolerance,
            now: self.clock.now(),
        })?;
        assert_access_token_hash(&self.id, &claims, response)?;
        Ok(claims)
    }

    async fn user_info(
        &self,
        metadata: &AuthorizationServerMetadata,
        access_token: Option<&str>,
        id_token_sub: Option<&Value>,
    ) -> Result<Option<Map<String, Value>>, ExternalAuthError> {
        let Some(endpoint) = metadata.userinfo_endpoint.as_deref() else {
            return Ok(None);
        };
        let authorization = format!("Bearer {}", access_token.unwrap_or("undefined"));
        let response = get(
            self.http.as_ref(),
            endpoint,
            &[
                ("authorization", &authorization),
                ("accept", "application/json"),
            ],
        )
        .await;
        let Ok(response) = response else {
            return Ok(None);
        };
        if !response.status().is_success() {
            return Ok(None);
        }
        let Ok(Value::Object(info)) = serde_json::from_slice::<Value>(response.body()) else {
            return Ok(None);
        };
        if info.get("sub") != id_token_sub {
            return Err(self.fail(
                ExternalAuthErrorCode::ProviderError,
                "the UserInfo response's \"sub\" does not match the id_token's — the provider \
                 described another user (OpenID Connect Core §5.3.2)."
                    .to_owned(),
            ));
        }
        Ok(Some(info))
    }

    /// The connector's issuer.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }
}

/// The ID token's protocol claims, which UserInfo never overrides.
const ID_TOKEN_CLAIMS: [&str; 19] = [
    "iss",
    "aud",
    "azp",
    "exp",
    "iat",
    "nbf",
    "nonce",
    "sub",
    "at_hash",
    "auth_time",
    "acr",
    "amr",
    "sid",
    "events",
    "c_hash",
    "s_hash",
    "jti",
    "cnf",
    "sub_jwk",
];

/// Member names UserInfo may not add to the profile's `raw` claims.
const PROTOTYPE_KEYS: [&str; 3] = ["__proto__", "constructor", "prototype"];

/// Merges UserInfo over the ID token's claims, keeping the protocol claims.
/// `email` and `email_verified` travel as a pair (`external-email-pairing` in
/// `spec/identity.yaml`).
fn merge_user_info(claims: &mut Map<String, Value>, mut info: Map<String, Value>) {
    let email = info.remove("email");
    let email_verified = info.remove("email_verified");
    for (name, value) in info {
        if !ID_TOKEN_CLAIMS.contains(&name.as_str()) && !PROTOTYPE_KEYS.contains(&name.as_str()) {
            claims.insert(name, value);
        }
    }
    if let Some(email) = email.filter(|email| email.as_str().is_some_and(|email| !email.is_empty()))
    {
        match email_verified {
            Some(verified) => {
                claims.insert("email_verified".to_owned(), verified);
            }
            None if claims.get("email") != Some(&email) => {
                claims.remove("email_verified");
            }
            None => {}
        }
        claims.insert("email".to_owned(), email);
    }
}

pub(super) fn authorization_url(
    provider: &str,
    client_id: &str,
    endpoint: &str,
    input: ExternalAuthorizationUrlInput<'_>,
) -> Result<String, ExternalAuthError> {
    let scope = input.scopes.join(" ");
    let challenge = input
        .code_verifier
        .filter(|v| !v.is_empty())
        .map(generate_code_challenge);
    let mut params = vec![
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", input.redirect_uri),
        ("scope", scope.as_str()),
        ("state", input.state),
    ];
    if let Some(nonce) = input.nonce.filter(|nonce| !nonce.is_empty()) {
        params.push(("nonce", nonce));
    }
    if let Some(challenge) = &challenge {
        params.extend([
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ]);
    }
    if let Some(prompt) = input.prompt.filter(|prompt| !prompt.is_empty()) {
        params.push(("prompt", prompt));
    }
    with_query_params(endpoint, &params).map_err(|error| {
        ExternalAuthError::new(
            provider,
            ExternalAuthErrorCode::Configuration,
            format!(
                "authorization endpoint \"{endpoint}\" is not a valid URL ({}).",
                describe(&error)
            ),
        )
    })
}

#[async_trait::async_trait]
impl ExternalProvider for OidcProvider {
    fn id(&self) -> &str {
        &self.id
    }

    fn display_name(&self) -> &str {
        &self.display_name
    }

    fn default_scopes(&self) -> &[String] {
        &self.default_scopes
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
    ) -> Result<String, ExternalAuthError> {
        let metadata = self.discover().await?;
        let Some(endpoint) = metadata.authorization_endpoint.as_deref() else {
            return Err(self.fail(
                ExternalAuthErrorCode::Configuration,
                format!(
                    "issuer \"{}\" metadata does not advertise an authorization_endpoint — it \
                     cannot drive a browser sign-in.",
                    self.issuer
                ),
            ));
        };
        authorization_url(&self.id, &self.client_id, endpoint, input)
    }

    async fn fetch_profile(
        &self,
        input: ExternalProfileInput<'_>,
    ) -> Result<ExternalProfile, ExternalAuthError> {
        let metadata = self.discover().await?;
        assert_authorization_response_issuer(
            &self.id,
            input.iss,
            &metadata.issuer,
            metadata.authorization_response_iss_parameter_supported == Some(true),
        )?;
        let response = self.exchange_code(&input).await?;
        let mut claims = self
            .validate_id_token(&response, &metadata, input.nonce)
            .await?;
        let user_info = self
            .user_info(
                &metadata,
                response.get("access_token").and_then(Value::as_str),
                claims.get("sub"),
            )
            .await?;
        if let Some(info) = user_info {
            merge_user_info(&mut claims, info);
        }
        let Some(subject) = string_member(&claims, "sub").filter(|sub| !sub.is_empty()) else {
            return Err(self.fail(
                ExternalAuthErrorCode::ProviderError,
                "id_token is missing the required \"sub\" claim.".to_owned(),
            ));
        };
        Ok(ExternalProfile {
            provider: self.id.clone(),
            subject,
            email: string_member(&claims, "email"),
            email_verified: claims.get("email_verified") == Some(&Value::Bool(true)),
            name: string_member(&claims, "name"),
            given_name: string_member(&claims, "given_name"),
            family_name: string_member(&claims, "family_name"),
            picture: string_member(&claims, "picture"),
            raw: claims,
        })
    }
}

/// The Google connector: an [`OidcProvider`] for
/// `https://accounts.google.com` with id `google`.
///
/// # Errors
///
/// None in practice; the issuer is fixed and valid.
pub fn google_provider(
    client_id: impl Into<String>,
    client_secret: impl Into<SecretString>,
    http: Arc<dyn HttpClient>,
    options: OidcProviderOptions,
) -> Result<OidcProvider, ExternalAuthError> {
    OidcProvider::new(
        "https://accounts.google.com",
        client_id,
        http,
        OidcProviderOptions {
            id: Some("google".to_owned()),
            display_name: Some("Google".to_owned()),
            client_secret: Some(client_secret.into()),
            ..options
        },
    )
}

#[cfg(test)]
mod tests;
