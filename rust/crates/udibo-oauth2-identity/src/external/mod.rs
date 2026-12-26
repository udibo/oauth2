//! External-provider (social sign-in) connectors: a storage-free flow that
//! turns "Sign in with Google, Microsoft, GitHub or any OpenID Connect provider" into a
//! verified, normalized [`ExternalProfile`].
//!
//! The library stores nothing: the caller keeps the [`ExternalAuthTransient`]
//! between [`ExternalAuthFlow::start`] and [`ExternalAuthFlow::finish`], and
//! decides what the profile means (create a user, link an account, refuse).
//! Key identities by `(provider, subject)` in your own storage.
//!
//! Every connector sends through an [`HttpClient`](udibo_oauth2::transport::HttpClient)
//! the application passes, within a 10-second deadline and a 64 KiB
//! response cap.

mod apple;
mod apple_client_secret;
mod error;
mod flow;
mod github;
mod id_token_keys;
mod microsoft;
mod oauth2;
mod oidc;
mod provider;
mod shared;
#[cfg(test)]
mod test_support;
mod token_exchange;

pub use apple::AppleProvider;
pub use apple_client_secret::{
    APPLE_AUDIENCE, APPLE_CLIENT_SECRET_MAX_TTL, AppleClientSecretFactory,
    AppleClientSecretOptions, AppleClientSecretSource, DEFAULT_APPLE_CLIENT_SECRET_RENEW_BEFORE,
    DEFAULT_APPLE_CLIENT_SECRET_TTL, generate_apple_client_secret,
};
pub use error::{ExternalAuthError, ExternalAuthErrorCode};
pub use flow::{
    DEFAULT_MAX_TRANSIENT_AGE, ExternalAuthFlow, ExternalAuthStart, ExternalAuthStartResult,
};
pub use github::GithubProvider;
pub use microsoft::{MicrosoftProvider, MicrosoftProviderOptions};
pub use oauth2::{
    OAuth2Endpoints, OAuth2ProfileMapper, OAuth2ProfileMapping, OAuth2Provider, OAuth2TokenResult,
    discord_provider,
};
pub use oidc::{OidcProvider, OidcProviderOptions, google_provider};
pub use provider::{
    ExternalAuthTransient, ExternalAuthorizationUrlInput, ExternalProfile, ExternalProfileInput,
    ExternalProvider,
};
pub use shared::{
    AzpPolicy, DEFAULT_ID_TOKEN_CLOCK_TOLERANCE, MAX_PROVIDER_RESPONSE_BYTES,
    PROVIDER_REQUEST_TIMEOUT,
};

#[cfg(test)]
mod tests;
