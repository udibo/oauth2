//! The authorization server.

mod authentication_request;
mod authorize;
mod client_authentication;
mod context;
mod form;
pub mod grants;
pub mod redirect_uri;
mod server;
pub mod signing_keys;

pub use authentication_request::{
    AuthenticationOutcome, DEFAULT_PROMPT_VALUES_SUPPORTED, parse_authentication_request,
    satisfies_authentication_request,
};
pub use authorize::{
    AuthenticateUser, Authenticated, Authentication, AuthorizeAuthentication, Consent,
    HandleConsent, parse_authorize_parameters,
};
pub use client_authentication::{
    AuthenticatedClient, ClientAuthMethod, CredentialTransport, PresentedCredentials,
    authenticate_client_credentials, extract_client_credentials,
};
pub use context::{
    AuthorizationCodeContext, DeviceAuthorizationContext, Endpoint, Endpoints, PasswordContext,
    ServerContext, endpoint_url,
};
pub use form::Form;
pub use grants::{Grant, IssuedToken, TokenBinding, TokenRequest};
pub use server::{
    AuthorizationServer, AuthorizationServerBuilder, CanIntrospect,
    DEFAULT_DISCOVERY_CACHE_CONTROL, DEFAULT_MAX_BODY_BYTES, EndSession, EndSessionRequest,
    EndSessionResult, IntrospectionClaims, OnRotatedOutRevocation, RotatedOutRevocation,
};
