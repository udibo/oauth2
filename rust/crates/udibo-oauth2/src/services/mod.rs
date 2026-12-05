//! The storage interfaces the servers read and write through: clients,
//! users, authorization codes, device authorizations and tokens, plus the
//! token policy and generator the grants issue tokens with.
//!
//! [`TokenReader`], and the [`Resolver`] and [`ResourceContext`] the servers
//! resolve each request's stores through, are available with the `resource`
//! feature; everything else needs `authorization`.
//!
//! Each is an `async` trait usable as `Arc<dyn Trait<T>>`. Implement them
//! with [`async_trait`](macro@async_trait), the attribute this module's traits are declared
//! with, and check an implementation with the contract kit in
//! `udibo-oauth2-testing`.
//!
//! Every method returns `Result<_, OAuth2Error>`. An [`OAuth2Error`] a store
//! returns reaches the response as that error; wrap any other failure with
//! [`OAuth2Error::unexpected`], which answers `server_error` without exposing
//! it.
//!
//! [`OAuth2Error`]: crate::error::OAuth2Error
//! [`OAuth2Error::unexpected`]: crate::error::OAuth2Error::unexpected

#[cfg(feature = "authorization")]
mod authorization_code;
#[cfg(feature = "authorization")]
mod client;
#[cfg(feature = "authorization")]
mod device_authorization;
mod resolve;
mod token;
#[cfg(feature = "authorization")]
mod token_policy;
#[cfg(feature = "authorization")]
mod user;

pub use async_trait::async_trait;
#[cfg(feature = "authorization")]
pub(crate) use authorization_code::random_uuid;
#[cfg(feature = "authorization")]
pub use authorization_code::{AuthorizationCodeService, DEFAULT_AUTHORIZATION_CODE_LIFETIME};
#[cfg(feature = "authorization")]
pub use client::ClientService;
#[cfg(feature = "authorization")]
pub use device_authorization::{DeviceAuthorizationKey, DeviceAuthorizationService};
pub use resolve::{Resolver, ResourceContext, StaticResolver};
pub use token::TokenReader;
#[cfg(feature = "authorization")]
pub use token::{
    AuthorizationCodeTokenStore, CodeExchange, DeviceCodeTokenStore, RefreshTokenStore, TokenStore,
    TokenTypeHint,
};
#[cfg(feature = "authorization")]
pub use token_policy::{
    AccessTokenExtensions, AccessTokenRequest, DEFAULT_ACCESS_TOKEN_LIFETIME,
    DEFAULT_REFRESH_TOKEN_LIFETIME, DefaultTokenPolicy, OpaqueTokenGenerator, RefreshTokenRequest,
    ResourcePolicy, ResourcePolicyContext, ScopeDecision, TokenGenerator, TokenPolicy,
};
#[cfg(feature = "authorization")]
pub use user::UserService;
