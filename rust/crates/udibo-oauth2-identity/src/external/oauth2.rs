//! [`OAuth2Provider`]: a generic plain OAuth 2.0 connector (no discovery, no
//! ID token) whose profile comes from a user-info endpoint or the token
//! response, mapped by the application.

use std::fmt;
use std::sync::Arc;

use serde_json::{Map, Value};
use udibo_oauth2::basic_auth::encode_basic_auth;
use udibo_oauth2::client::TokenEndpointAuthMethod;
use udibo_oauth2::pkce::generate_code_challenge;
use udibo_oauth2::secret::SecretString;
use udibo_oauth2::transport::HttpClient;

use super::shared::{
    SentCredentials, assert_authorization_response_issuer, describe, error_body_suffix, get,
    is_provider_url, read_failed, with_query_params,
};
use super::token_exchange::{TokenExchange, run_token_exchange};
use super::{
    ExternalAuthError, ExternalAuthErrorCode, ExternalAuthorizationUrlInput, ExternalProfile,
    ExternalProfileInput, ExternalProvider,
};

/// The token response an [`OAuth2ProfileMapper`] sees. Its `Debug` output
/// redacts the token and lists only the names in `raw`.
#[derive(Clone)]
#[non_exhaustive]
pub struct OAuth2TokenResult {
    /// The access token.
    pub access_token: SecretString,
    /// The whole token response.
    pub raw: Map<String, Value>,
}

impl fmt::Debug for OAuth2TokenResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuth2TokenResult")
            .field("access_token", &self.access_token)
            .field("raw", &super::provider::RawNames(&self.raw))
            .finish()
    }
}

/// The normalized fields an [`OAuth2ProfileMapper`] picks out of a provider
/// profile. `subject` must be the provider's stable, non-empty user id.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OAuth2ProfileMapping {
    /// The provider's stable user id.
    pub subject: String,
    /// The email address.
    pub email: Option<String>,
    /// Whether the provider asserted the email is verified.
    pub email_verified: bool,
    /// Display name.
    pub name: Option<String>,
    /// Given name.
    pub given_name: Option<String>,
    /// Family name.
    pub family_name: Option<String>,
    /// Picture URL.
    pub picture: Option<String>,
}

/// Maps a provider's profile (the user-info response, or the token response
/// without a user-info endpoint) to [`OAuth2ProfileMapping`].
pub type OAuth2ProfileMapper =
    Arc<dyn Fn(&Map<String, Value>, &OAuth2TokenResult) -> OAuth2ProfileMapping + Send + Sync>;

/// The endpoints of an [`OAuth2Provider`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct OAuth2Endpoints {
    /// The authorization endpoint.
    pub authorization: String,
    /// The token endpoint.
    pub token: String,
    /// The user-info (profile) endpoint, read with the access token. Without
    /// one, the profile is the token response.
    pub user_info: Option<String>,
}

impl OAuth2Endpoints {
    /// The authorization and token endpoints.
    pub fn new(authorization: impl Into<String>, token: impl Into<String>) -> Self {
        Self {
            authorization: authorization.into(),
            token: token.into(),
            user_info: None,
        }
    }

    /// Reads the profile from `url`.
    #[must_use]
    pub fn with_user_info(mut self, url: impl Into<String>) -> Self {
        self.user_info = Some(url.into());
        self
    }
}

const RESERVED_AUTHORIZATION_PARAMS: [&str; 6] = [
    "client_secret",
    "code_verifier",
    "access_token",
    "code_challenge",
    "code_challenge_method",
    "nonce",
];

/// A plain OAuth 2.0 connector, for providers
/// [`OidcProvider`](super::OidcProvider) cannot cover. The client
/// authenticates with `client_secret` in the form, or as
/// [`with_token_endpoint_auth_method`](Self::with_token_endpoint_auth_method)
/// says.
pub struct OAuth2Provider {
    id: String,
    display_name: String,
    endpoints: OAuth2Endpoints,
    client_id: String,
    client_secret: SecretString,
    token_endpoint_auth_method: TokenEndpointAuthMethod,
    map_profile: OAuth2ProfileMapper,
    default_scopes: Vec<String>,
    scope_separator: String,
    uses_pkce: bool,
    authorization_params: Vec<(String, String)>,
    issuer: Option<(String, bool)>,
    http: Arc<dyn HttpClient>,
}

impl fmt::Debug for OAuth2Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuth2Provider")
            .field("id", &self.id)
            .field("endpoints", &self.endpoints)
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

impl OAuth2Provider {
    /// A connector named `id` (used in profiles and errors) and
    /// `display_name` (used in messages), requesting no scopes until
    /// [`with_scopes`](Self::with_scopes), without PKCE.
    pub fn new(
        id: impl Into<String>,
        display_name: impl Into<String>,
        endpoints: OAuth2Endpoints,
        client_id: impl Into<String>,
        client_secret: impl Into<SecretString>,
        map_profile: OAuth2ProfileMapper,
        http: Arc<dyn HttpClient>,
    ) -> Self {
        Self {
            id: id.into(),
            display_name: display_name.into(),
            endpoints,
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            token_endpoint_auth_method: TokenEndpointAuthMethod::ClientSecretPost,
            map_profile,
            default_scopes: Vec::new(),
            scope_separator: " ".to_owned(),
            uses_pkce: false,
            authorization_params: Vec::new(),
            issuer: None,
            http,
        }
    }

    /// How the client secret reaches the token endpoint; in the form unless
    /// set. Pass [`TokenEndpointAuthMethod::ClientSecretBasic`] for a provider
    /// that reads it only from an HTTP Basic header.
    #[must_use]
    pub fn with_token_endpoint_auth_method(mut self, method: TokenEndpointAuthMethod) -> Self {
        self.token_endpoint_auth_method = method;
        self
    }

    /// The scopes requested when the caller names none.
    #[must_use]
    pub fn with_scopes(mut self, scopes: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.default_scopes = scopes.into_iter().map(Into::into).collect();
        self
    }

    /// Joins scopes with `separator` instead of a space (some providers
    /// want a comma).
    #[must_use]
    pub fn with_scope_separator(mut self, separator: impl Into<String>) -> Self {
        self.scope_separator = separator.into();
        self
    }

    /// Sends a PKCE S256 challenge and the verifier.
    #[must_use]
    pub fn with_pkce(mut self, uses_pkce: bool) -> Self {
        self.uses_pkce = uses_pkce;
        self
    }

    /// Adds a fixed parameter to every authorization URL; the protocol's own
    /// parameters win. A name the connector owns (`client_secret`,
    /// `code_verifier`, `access_token`, `code_challenge`,
    /// `code_challenge_method` or `nonce`, compared exactly) here or in the
    /// authorization endpoint's query makes every start and finish fail with
    /// [`ExternalAuthErrorCode::Configuration`], as does an endpoint or issuer
    /// that is not `https` (plain `http` only on `localhost`, `127.0.0.1` or
    /// `[::1]`).
    #[must_use]
    pub fn with_authorization_param(
        mut self,
        name: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        self.authorization_params.push((name.into(), value.into()));
        self
    }

    /// The provider's issuer identifier: a callback `iss` (RFC 9207) must
    /// equal it, and when `iss_parameter_supported` (the provider
    /// advertises `authorization_response_iss_parameter_supported`) a
    /// callback without one is refused.
    #[must_use]
    pub fn with_issuer(mut self, issuer: impl Into<String>, iss_parameter_supported: bool) -> Self {
        self.issuer = Some((issuer.into(), iss_parameter_supported));
        self
    }

    fn check_configuration(&self) -> Result<(), ExternalAuthError> {
        let configuration = |message: String| {
            ExternalAuthError::new(&self.id, ExternalAuthErrorCode::Configuration, message)
        };
        for (name, value) in [
            (
                "authorization endpoint",
                Some(&self.endpoints.authorization),
            ),
            ("token endpoint", Some(&self.endpoints.token)),
            ("user-info endpoint", self.endpoints.user_info.as_ref()),
            ("issuer", self.issuer.as_ref().map(|(issuer, _)| issuer)),
        ] {
            if value.is_some_and(|value| !is_provider_url(value)) {
                return Err(configuration(format!(
                    "the {name} must be an https URL without user information or a fragment, so \
                     the client secret and tokens never travel in cleartext. Only localhost, \
                     127.0.0.1 and [::1] may use http, for development."
                )));
            }
        }
        let endpoint_query = url::Url::parse(&self.endpoints.authorization)
            .map(|url| {
                url.query_pairs()
                    .map(|(name, _)| name.into_owned())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let names = self
            .authorization_params
            .iter()
            .map(|(name, _)| name.as_str())
            .chain(endpoint_query.iter().map(String::as_str));
        for name in names {
            if RESERVED_AUTHORIZATION_PARAMS.contains(&name) {
                return Err(configuration(format!(
                    "authorization parameters must not set \"{name}\": it is a credential or a \
                     binding the connector owns."
                )));
            }
        }
        Ok(())
    }

    async fn exchange_code(
        &self,
        input: &ExternalProfileInput<'_>,
    ) -> Result<OAuth2TokenResult, ExternalAuthError> {
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", input.code),
            ("redirect_uri", input.redirect_uri),
        ];
        let authorization = (self.token_endpoint_auth_method
            == TokenEndpointAuthMethod::ClientSecretBasic)
            .then(|| encode_basic_auth(&self.client_id, self.client_secret.expose_secret()));
        if authorization.is_none() {
            form.push(("client_id", self.client_id.as_str()));
            form.push(("client_secret", self.client_secret.expose_secret()));
        }
        if let Some(verifier) = input.code_verifier.filter(|verifier| !verifier.is_empty()) {
            form.push(("code_verifier", verifier));
        }
        let hint = format!(
            "Check that clientId/clientSecret and the redirect URI match the {} app \
             registration, then try again.",
            self.display_name
        );
        let result = run_token_exchange(
            self.http.as_ref(),
            TokenExchange {
                provider: &self.id,
                display_name: &self.display_name,
                endpoint: &self.endpoints.token,
                authorization: authorization.as_deref(),
                form,
                required_field: "access_token",
                http_error_hint: &hint,
                token_error_hint: oauth2_token_error_hint,
            },
        )
        .await?;
        Ok(OAuth2TokenResult {
            access_token: SecretString::from(result.value),
            raw: result.raw,
        })
    }

    async fn fetch_user_info(
        &self,
        url: &str,
        access_token: &SecretString,
    ) -> Result<Map<String, Value>, ExternalAuthError> {
        let fail = |message: String| {
            ExternalAuthError::new(&self.id, ExternalAuthErrorCode::ProviderError, message)
        };
        let source = format!("the {} profile endpoint", self.display_name);
        let authorization = format!("Bearer {}", access_token.expose_secret());
        let response = get(
            self.http.as_ref(),
            url,
            &[
                ("authorization", &authorization),
                ("accept", "application/json"),
            ],
        )
        .await
        .map_err(|error| read_failed(&self.id, &source, error))?;
        if !response.status().is_success() {
            let mut sent = SentCredentials::default();
            sent.add(access_token.expose_secret());
            sent.add(self.client_secret.expose_secret());
            return Err(fail(format!(
                "profile endpoint responded with HTTP {}{}. The access token was issued but \
                 lacks profile access — ensure the identity scope is requested.",
                response.status().as_u16(),
                error_body_suffix(response.body(), &sent)
            )));
        }
        match serde_json::from_slice::<Value>(response.body()) {
            Ok(Value::Object(profile)) => Ok(profile),
            Ok(_) => Err(fail(format!(
                "{source} returned JSON that was not an object."
            ))),
            Err(error) => Err(fail(format!(
                "{source} returned a response that was not valid JSON ({}).",
                describe(&error)
            ))
            .with_source(error)),
        }
    }
}

#[async_trait::async_trait]
impl ExternalProvider for OAuth2Provider {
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
        self.uses_pkce
    }

    fn uses_nonce(&self) -> bool {
        false
    }

    async fn build_authorization_url(
        &self,
        input: ExternalAuthorizationUrlInput<'_>,
    ) -> Result<String, ExternalAuthError> {
        self.check_configuration()?;
        let scope = input.scopes.join(&self.scope_separator);
        let challenge = input
            .code_verifier
            .filter(|verifier| !verifier.is_empty())
            .map(generate_code_challenge);
        let mut params: Vec<(&str, &str)> = self
            .authorization_params
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        params.extend([
            ("response_type", "code"),
            ("client_id", self.client_id.as_str()),
            ("redirect_uri", input.redirect_uri),
            ("scope", scope.as_str()),
            ("state", input.state),
        ]);
        if let Some(challenge) = &challenge {
            params.extend([
                ("code_challenge", challenge.as_str()),
                ("code_challenge_method", "S256"),
            ]);
        }
        if let Some(prompt) = input.prompt.filter(|prompt| !prompt.is_empty()) {
            params.push(("prompt", prompt));
        }
        with_query_params(&self.endpoints.authorization, &params).map_err(|error| {
            ExternalAuthError::new(
                &self.id,
                ExternalAuthErrorCode::Configuration,
                format!(
                    "authorization endpoint \"{}\" is not a valid URL ({error}).",
                    self.endpoints.authorization
                ),
            )
        })
    }

    async fn fetch_profile(
        &self,
        input: ExternalProfileInput<'_>,
    ) -> Result<ExternalProfile, ExternalAuthError> {
        self.check_configuration()?;
        match &self.issuer {
            Some((issuer, required)) => {
                assert_authorization_response_issuer(&self.id, input.iss, issuer, *required)?;
            }
            None if input.iss.is_some() => {
                return Err(ExternalAuthError::new(
                    &self.id,
                    ExternalAuthErrorCode::InvalidCallback,
                    "the callback carries an \"iss\" (RFC 9207) but no issuer is configured to \
                     check it against — set the provider's issuer identifier with `with_issuer`.",
                ));
            }
            None => {}
        }
        let tokens = self.exchange_code(&input).await?;
        let user_info = match &self.endpoints.user_info {
            Some(url) => Some(self.fetch_user_info(url, &tokens.access_token).await?),
            None => None,
        };
        let profile = user_info.as_ref().unwrap_or(&tokens.raw);
        let mapped = (self.map_profile)(profile, &tokens);
        if mapped.subject.is_empty() {
            return Err(ExternalAuthError::new(
                &self.id,
                ExternalAuthErrorCode::ProviderError,
                format!(
                    "the {} profile is missing a stable subject id.",
                    self.display_name
                ),
            ));
        }
        Ok(ExternalProfile {
            provider: self.id.clone(),
            subject: mapped.subject,
            email: mapped.email,
            email_verified: mapped.email_verified,
            name: mapped.name,
            given_name: mapped.given_name,
            family_name: mapped.family_name,
            picture: mapped.picture,
            raw: user_info.unwrap_or_default(),
        })
    }
}

fn oauth2_token_error_hint(error: Option<&str>) -> String {
    match error {
        Some("invalid_client" | "unauthorized_client") => {
            "The provider rejected the client credentials — check clientId and clientSecret \
             against the app registration."
        }
        Some("invalid_grant") => {
            "The provider rejected the code — it expired, was already used, or the redirect URI \
             does not match the registered one. Ask the user to start again."
        }
        Some("invalid_scope") => {
            "The provider rejected the requested scopes — check the connector's scopes against \
             what the app registration allows."
        }
        _ => "The code may have expired or already been used — ask the user to start again.",
    }
    .to_owned()
}

/// A string member, or `None`.
pub(crate) fn string_member(object: &Map<String, Value>, name: &str) -> Option<String> {
    object.get(name).and_then(Value::as_str).map(str::to_owned)
}

const DISCORD_AUTHORIZE_URL: &str = "https://discord.com/api/oauth2/authorize";
const DISCORD_TOKEN_URL: &str = "https://discord.com/api/oauth2/token";
const DISCORD_USER_URL: &str = "https://discord.com/api/users/@me";

fn discord_avatar(user: &Map<String, Value>) -> Option<String> {
    let id = user
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_digit()))?;
    let avatar = user
        .get("avatar")
        .and_then(Value::as_str)
        .filter(|avatar| is_discord_image_hash(avatar))?;
    let extension = if avatar.starts_with("a_") {
        "gif"
    } else {
        "png"
    };
    Some(format!(
        "https://cdn.discordapp.com/avatars/{id}/{avatar}.{extension}"
    ))
}

fn is_discord_image_hash(avatar: &str) -> bool {
    let hash = avatar.strip_prefix("a_").unwrap_or(avatar);
    (1..=64).contains(&hash.len())
        && hash
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// The Discord connector: an [`OAuth2Provider`] with id `discord`, scopes
/// `identify email`, and the profile from `/users/@me` (`verified` is the
/// email flag; the name is `global_name`, else `username`).
pub fn discord_provider(
    client_id: impl Into<String>,
    client_secret: impl Into<SecretString>,
    http: Arc<dyn HttpClient>,
) -> OAuth2Provider {
    OAuth2Provider::new(
        "discord",
        "Discord",
        OAuth2Endpoints::new(DISCORD_AUTHORIZE_URL, DISCORD_TOKEN_URL)
            .with_user_info(DISCORD_USER_URL),
        client_id,
        client_secret,
        Arc::new(
            |profile: &Map<String, Value>, _: &OAuth2TokenResult| OAuth2ProfileMapping {
                subject: string_member(profile, "id").unwrap_or_default(),
                email: string_member(profile, "email"),
                email_verified: profile.get("verified") == Some(&Value::Bool(true)),
                name: string_member(profile, "global_name")
                    .filter(|name| !name.is_empty())
                    .or_else(|| string_member(profile, "username")),
                picture: discord_avatar(profile),
                ..OAuth2ProfileMapping::default()
            },
        ),
        http,
    )
    .with_issuer("https://discord.com", true)
    .with_pkce(true)
    .with_scopes(["identify", "email"])
}

#[cfg(test)]
mod tests;
