//! The data the OAuth 2.0 roles exchange: clients, tokens, codes, device
//! authorizations, authentication events, authorization checks and the JSON
//! bodies of responses.

mod authentication;
mod authorization;
#[cfg(feature = "authorization")]
mod authorization_code;
mod client;
#[cfg(feature = "authorization")]
mod device_authorization;
mod grant_type;
mod responses;
mod token;
mod user;

pub use authentication::{AuthenticationContext, AuthenticationRequest};
pub use authorization::{
    Authorization, AuthorizationFailure, OrganizationContext, OrganizationMatch,
    OrganizationRequirement, RequireConditions, authorization_from_claims,
};
#[cfg(feature = "authorization")]
pub use authorization_code::{AuthorizationCode, AuthorizeParameters};
pub use client::{
    AccessTokenFormat, Client, ClientCredentials, SigningAlgorithm, UnknownSigningAlgorithm,
};
#[cfg(feature = "authorization")]
pub use device_authorization::DeviceAuthorization;
pub use grant_type::{ExtensionGrantType, GrantType, InvalidGrantType};
pub use responses::{AuthorizationServerMetadata, DeviceAuthorizationResponse, ErrorResponse};
pub use token::{
    ActorClaim, Audience, IntrospectionResponse, RefreshToken, Token, TokenConfirmation,
    TokenResponse, TokenType,
};
pub use user::User;
