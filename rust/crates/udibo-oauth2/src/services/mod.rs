//! The storage interfaces the authorization server reads and writes through:
//! clients, users, authorization codes and device authorizations.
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

mod authorization_code;
mod client;
mod device_authorization;
mod user;

pub use async_trait::async_trait;
pub use authorization_code::{
    AuthorizationCodeRef, AuthorizationCodeService, DEFAULT_AUTHORIZATION_CODE_LIFETIME,
};
pub use client::{ClientRef, ClientService};
pub use device_authorization::{DeviceAuthorizationRef, DeviceAuthorizationService};
pub use user::UserService;
