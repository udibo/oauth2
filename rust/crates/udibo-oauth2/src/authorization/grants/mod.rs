//! The grant types the token endpoint serves, and the shared steps a custom
//! [`Grant`] composes: scope acceptance, token generation and saving.

mod authorization_code;
mod client_credentials;
mod device_authorization;
mod grant;
mod issue;
mod password;
mod refresh_token;
pub(crate) mod resource_indicator;
mod token_exchange;

/// The grant types the authorization server's built-in slots serve, in the
/// order `grant_types_supported` lists them. A grant registered with
/// [`AuthorizationServerBuilder::grant`](crate::authorization::AuthorizationServerBuilder::grant)
/// may not use one.
pub const BUILT_IN_GRANT_TYPES: [&str; 6] = [
    "authorization_code",
    "urn:ietf:params:oauth:grant-type:device_code",
    "refresh_token",
    "client_credentials",
    "password",
    "urn:ietf:params:oauth:grant-type:token-exchange",
];

pub use authorization_code::{
    AuthorizationCodeGrant, CodeReuseEvent, GenerateAuthorizationCode, OnCodeReuse,
};
pub use client_credentials::ClientCredentialsGrant;
pub use device_authorization::DeviceAuthorizationGrant;
pub use grant::{Grant, IssuedToken, TokenBinding, TokenRequest};
pub use issue::{
    GenerateTokenRequest, accept_scope, binding_extensions, cap_at_family_expiry, generate_token,
    parse_scope, save_issued_token,
};
pub use password::PasswordGrant;
pub use refresh_token::{OnTokenReuse, RefreshTokenGrant, TokenReuseEvent};
pub use token_exchange::{
    ACCESS_TOKEN_TYPE, OnTokenExchange, TOKEN_EXCHANGE_GRANT_TYPE, TokenExchangeContext,
    TokenExchangeEvent, TokenExchangeGrant, TokenExchangeOutcome, TokenExchangePolicy,
};
