//! The grant types the token endpoint serves, and the shared steps a custom
//! [`Grant`] composes: scope acceptance, token generation and saving.

mod client_credentials;
mod grant;
mod issue;
mod resource_indicator;

pub use client_credentials::ClientCredentialsGrant;
pub use grant::{Grant, IssuedToken, TokenBinding, TokenRequest};
pub use issue::{
    GenerateTokenRequest, accept_scope, binding_extensions, cap_at_family_expiry, generate_token,
    parse_scope, save_issued_token,
};
