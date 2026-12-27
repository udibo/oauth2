//! The contract between [`ExternalAuthFlow`](super::ExternalAuthFlow) and a
//! provider connector. A provider's job ends at a verified, normalized
//! [`ExternalProfile`]; what the application does with it is its own.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use udibo_oauth2::secret::SecretString;

use super::ExternalAuthError;
use async_trait::async_trait;

/// A verified, normalized profile from a provider. Its `Debug` output
/// lists the names in [`raw`](Self::raw) but not their values, which can
/// hold the provider's tokens.
#[derive(Clone, Default, PartialEq)]
#[non_exhaustive]
pub struct ExternalProfile {
    /// The provider id, such as `google`.
    pub provider: String,
    /// The provider's stable id for the user (OIDC `sub`, GitHub user id).
    /// Key identities by `(provider, subject)`, never by email.
    pub subject: String,
    /// The user's email address, when shared.
    pub email: Option<String>,
    /// `true` only when the provider asserted the email is verified. Never
    /// link accounts on an unverified email.
    pub email_verified: bool,
    /// Display name, when shared.
    pub name: Option<String>,
    /// Given name, when shared.
    pub given_name: Option<String>,
    /// Family name, when shared.
    pub family_name: Option<String>,
    /// Picture URL, when shared.
    pub picture: Option<String>,
    /// The provider's raw claims or profile.
    pub raw: Map<String, Value>,
}

impl std::fmt::Debug for ExternalProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExternalProfile")
            .field("provider", &self.provider)
            .field("subject", &self.subject)
            .field("email", &self.email)
            .field("email_verified", &self.email_verified)
            .field("name", &self.name)
            .field("given_name", &self.given_name)
            .field("family_name", &self.family_name)
            .field("picture", &self.picture)
            .field("raw", &RawNames(&self.raw))
            .finish()
    }
}

/// `Debug` for a provider's raw JSON that shows member names only.
pub(crate) struct RawNames<'a>(pub(crate) &'a Map<String, Value>);

impl std::fmt::Debug for RawNames<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_set().entries(self.0.keys()).finish()
    }
}

impl ExternalProfile {
    /// A profile with only the provider and subject set.
    pub fn new(provider: impl Into<String>, subject: impl Into<String>) -> Self {
        Self {
            provider: provider.into(),
            subject: subject.into(),
            ..Self::default()
        }
    }
}

/// The per-attempt state [`ExternalAuthFlow::start`](super::ExternalAuthFlow::start)
/// returns. Keep it in a sealed cookie or the session (it serializes to the
/// TypeScript package's JSON shape) and hand it back to
/// [`finish`](super::ExternalAuthFlow::finish).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ExternalAuthTransient {
    /// The CSRF token the provider echoes as the callback `state`.
    pub state: String,
    /// The PKCE code verifier, when the provider uses PKCE.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_verifier: Option<SecretString>,
    /// The OIDC nonce, when the provider uses one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    /// The provider the attempt was started with.
    pub provider: String,
    /// The redirect URI the authorization request was built with.
    pub redirect_uri: String,
    /// When the attempt started, in milliseconds since the Unix epoch.
    pub created_at: u64,
}

/// What [`ExternalProvider::build_authorization_url`] builds from.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct ExternalAuthorizationUrlInput<'a> {
    /// The callback URL registered with the provider.
    pub redirect_uri: &'a str,
    /// The `state` to send.
    pub state: &'a str,
    /// The PKCE code verifier to derive the S256 challenge from.
    pub code_verifier: Option<&'a str>,
    /// The OIDC nonce to send.
    pub nonce: Option<&'a str>,
    /// The scopes to request.
    pub scopes: &'a [String],
    /// The OIDC `prompt`, such as `select_account`.
    pub prompt: Option<&'a str>,
}

impl std::fmt::Debug for ExternalAuthorizationUrlInput<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExternalAuthorizationUrlInput")
            .finish_non_exhaustive()
    }
}

/// What [`ExternalProvider::fetch_profile`] redeems.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct ExternalProfileInput<'a> {
    /// The callback's authorization code.
    pub code: &'a str,
    /// The redirect URI the flow started with.
    pub redirect_uri: &'a str,
    /// The PKCE code verifier, when PKCE was used.
    pub code_verifier: Option<&'a str>,
    /// The nonce the ID token must carry, when one was sent.
    pub nonce: Option<&'a str>,
    /// The callback's `iss` (RFC 9207), when it carried one. Refuse the
    /// callback before redeeming `code` when this is not exactly the
    /// provider's issuer, or is missing from a provider that advertises
    /// `authorization_response_iss_parameter_supported`.
    pub iss: Option<&'a str>,
}

impl std::fmt::Debug for ExternalProfileInput<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExternalProfileInput")
            .finish_non_exhaustive()
    }
}

/// What a connector provides for [`ExternalAuthFlow`](super::ExternalAuthFlow)
/// to drive it. The flow owns state, expiry and callback errors; the
/// provider owns the wire protocol. Implement it only for a provider the
/// built-in connectors, including [`OidcProvider`](super::OidcProvider) and
/// [`OAuth2Provider`](super::OAuth2Provider), cannot cover.
#[async_trait]
pub trait ExternalProvider: Send + Sync {
    /// The stable id used in profiles and error messages.
    fn id(&self) -> &str;
    /// The human-readable name, such as `Google`.
    fn display_name(&self) -> &str;
    /// The scopes requested when the caller names none.
    fn default_scopes(&self) -> &[String];
    /// Whether the flow generates a PKCE code verifier.
    fn uses_pkce(&self) -> bool;
    /// Whether the flow generates an OIDC nonce.
    fn uses_nonce(&self) -> bool;

    /// Builds the provider's authorization URL.
    ///
    /// # Errors
    ///
    /// `configuration` when the authorization endpoint cannot be resolved.
    async fn build_authorization_url(
        &self,
        input: ExternalAuthorizationUrlInput<'_>,
    ) -> Result<String, ExternalAuthError>;

    /// Redeems the code and answers the verified, normalized profile.
    ///
    /// # Errors
    ///
    /// `provider_error` when the exchange or a profile read fails,
    /// `nonce_mismatch` when the ID token nonce is not `input.nonce`, and
    /// `invalid_callback` when `input.iss` is refused.
    async fn fetch_profile(
        &self,
        input: ExternalProfileInput<'_>,
    ) -> Result<ExternalProfile, ExternalAuthError>;
}
