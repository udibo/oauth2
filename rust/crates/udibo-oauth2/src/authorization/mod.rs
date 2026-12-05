//! The authorization server.

mod authentication_request;
mod authorize;
mod client_authentication;
mod form;
pub mod redirect_uri;

pub use authentication_request::{
    AuthenticationOutcome, DEFAULT_PROMPT_VALUES_SUPPORTED, parse_authentication_request,
    satisfies_authentication_request,
};
pub use authorize::parse_authorize_parameters;
pub use client_authentication::{
    AuthenticatedClient, ClientAuthMethod, CredentialTransport, PresentedCredentials,
    authenticate_client_credentials, extract_client_credentials,
};
pub use form::Form;
