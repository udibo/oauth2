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

pub(crate) use authorization_code::well_formed_actor;
pub use authorization_code::{
    AuthorizationCodeGrant, CodeReuseEvent, GenerateAuthorizationCode, OnCodeReuse,
};
pub use client_credentials::ClientCredentialsGrant;
pub use device_authorization::DeviceAuthorizationGrant;
pub(crate) use grant::PrepareResponse;
pub use grant::{Grant, IssuedToken, TokenBinding, TokenRequest};
pub use issue::{
    GenerateTokenRequest, accept_scope, binding_extensions, cap_at_family_expiry, generate_token,
    parse_scope, save_issued_token,
};
pub use password::PasswordGrant;
pub use refresh_token::{OnTokenReuse, RefreshTokenGrant, TokenReuseEvent};
pub use token_exchange::{
    ACCESS_TOKEN_TYPE, OnTokenExchange, TokenExchangeContext, TokenExchangeEvent,
    TokenExchangeGrant, TokenExchangeOutcome, TokenExchangePolicy,
};
