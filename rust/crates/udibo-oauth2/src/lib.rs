//! OAuth 2.0 and OpenID Connect for Rust, with the same protocol behavior as the
//! [`@udibo/oauth2`](https://github.com/udibo/oauth2/tree/main/typescript)
//! TypeScript package.
//!
//! The crate is framework-free: every server takes an [`http::Request`] of
//! [`Bytes`](bytes::Bytes) and answers an [`http::Response`].
//! [`udibo-oauth2-axum`](https://docs.rs/udibo-oauth2-axum) mounts them in
//! axum, and [`udibo-oauth2-testing`](https://docs.rs/udibo-oauth2-testing)
//! holds in-memory stores and an in-process authorization server for tests.
//!
//! # Example
//!
//! A resource server that accepts a token and requires the `profile` scope.
//! In production the [`TokenReader`](services::TokenReader) is a
//! [`JwksTokenReader`](resource::JwksTokenReader) or an
//! [`IntrospectionTokenReader`](resource::IntrospectionTokenReader) pointed at
//! your issuer; here it answers from a map so the example runs on its own.
//!
//! ```
//! # #[cfg(feature = "resource")]
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use std::borrow::Cow;
//! use std::collections::HashMap;
//!
//! use udibo_oauth2::OAuth2Types;
//! use udibo_oauth2::error::ServiceError;
//! use udibo_oauth2::models::{Client, Token, User};
//! use udibo_oauth2::resource::ResourceServer;
//! use udibo_oauth2::scope::Scope;
//! use udibo_oauth2::services::{ResourceContext, StaticResolver, TokenReader, async_trait};
//!
//! // Your client and user types: a resource server needs only their ids.
//! #[derive(Clone, Debug)]
//! struct ApiClient(String);
//! impl Client for ApiClient {
//!     fn id(&self) -> &str { &self.0 }
//! }
//! #[derive(Clone, Debug)]
//! struct ApiUser(String);
//! impl User for ApiUser {
//!     fn id(&self) -> Cow<'_, str> { Cow::Borrowed(&self.0) }
//! }
//! #[derive(Clone, Debug)]
//! struct Api;
//! impl OAuth2Types for Api {
//!     type Client = ApiClient;
//!     type User = ApiUser;
//! }
//!
//! struct Tokens(HashMap<&'static str, Token<Api>>);
//!
//! #[async_trait]
//! impl TokenReader<Api> for Tokens {
//!     async fn get_token(&self, value: &str) -> Result<Option<Token<Api>>, ServiceError> {
//!         Ok(self.0.get(value).cloned())
//!     }
//! }
//!
//! impl ResourceContext<Api> for Tokens {
//!     type TokenReader = Self;
//!     fn token_reader(&self) -> &Self { self }
//! }
//!
//! let mut token = Token::new("token-1", ApiClient("web".into()));
//! token.user = Some(ApiUser("ada".into()));
//! token.scope = Some("openid profile".parse()?);
//! let server = ResourceServer::new(StaticResolver::new(Tokens(HashMap::from([("token-1", token)]))));
//!
//! let profile: Scope = "profile".parse()?;
//! let request = http::Request::get("https://api.example.com/me")
//!     .header("authorization", "Bearer token-1")
//!     .body(bytes::Bytes::new())?;
//! let accepted = futures_executor::block_on(server.authenticate(&request, Some(&profile)))?;
//! assert_eq!(accepted.user().map(|user| user.0.as_str()), Some("ada"));
//!
//! // A refusal becomes its 401 or 403 answer, with the WWW-Authenticate challenge.
//! let anonymous = http::Request::get("https://api.example.com/me").body(bytes::Bytes::new())?;
//! let refused = futures_executor::block_on(server.authenticate(&anonymous, Some(&profile)));
//! let error = refused.err().ok_or("a request without a token is refused")?;
//! assert_eq!(server.error_response(&error).status(), 401);
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "resource"))]
//! # fn main() {}
//! ```
//!
//! # Where to start
//!
//! | You want to | Start with | Feature |
//! | --- | --- | --- |
//! | Accept access tokens in an API | [`resource::ResourceServer`] | `resource` |
//! | Call APIs as a client: client credentials, authorization code with PKCE, device flow, refresh | [`client::DirectClient`] | `client` |
//! | Sign users in to a browser app with tokens kept on the server | [`bff::Bff`] | `bff` |
//! | Issue tokens from your own app | [`authorization::AuthorizationServer`] | `authorization` |
//! | Fetch keys, metadata and introspection answers over HTTP | [`transport::ReqwestHttpClient`] | `reqwest` |
//!
//! Each guide walks through one of these as a whole program: [protect an
//! API], [sign users in with a backend-for-frontend], [host an authorization
//! server] and [test your integration]. The [examples] run all three roles
//! together. Sign-in pages, MFA, passkeys and external providers for a server
//! you host are in
//! [`udibo-oauth2-identity`](https://docs.rs/udibo-oauth2-identity).
//!
//! [protect an API]: https://github.com/udibo/oauth2/blob/main/rust/docs/guides/protect-an-api.md
//! [sign users in with a backend-for-frontend]: https://github.com/udibo/oauth2/blob/main/rust/docs/guides/add-sign-in.md
//! [host an authorization server]: https://github.com/udibo/oauth2/blob/main/rust/docs/guides/host-an-authorization-server.md
//! [test your integration]: https://github.com/udibo/oauth2/blob/main/rust/docs/guides/testing.md
//! [examples]: https://github.com/udibo/oauth2/tree/main/rust/examples
//!
//! # Features
//!
//! Each role is a feature, so an application compiles only what it uses:
//!
//! | Feature | Adds |
//! | --- | --- |
//! | `resource` | [`ResourceServer`](resource::ResourceServer), JWKS and introspection token readers, DPoP checks |
//! | `authorization` | [`AuthorizationServer`](authorization::AuthorizationServer), grants, signing keys, ID tokens |
//! | `client` | [`DirectClient`](client::DirectClient), token storage, discovery, the permission check client |
//! | `bff` | [`Bff`](bff::Bff): server-held sessions over the client |
//! | `reqwest` | [`ReqwestHttpClient`](transport::ReqwestHttpClient), an HTTP client over reqwest and rustls |
//! | `public-suffix` | Public Suffix List checks for wildcard redirect registration |
//!
//! Cryptography comes from one backend:
//!
//! - `aws-lc-rs` (default): for servers. Add `fips` to use aws-lc-rs's FIPS 140-3
//!   validated module.
//! - `rust-crypto`: pure Rust, for `wasm32-unknown-unknown` and other targets
//!   aws-lc-rs cannot build for. Turn off default features to use it. RSA keys
//!   can verify signatures but not sign with this backend.
//!
//! When both are enabled, `aws-lc-rs` is used.
//!
//! # Before you deploy
//!
//! Read the [deployment guide] and [known limitations]: replace in-memory
//! stores with shared ones, run the
//! [contract suites](https://docs.rs/udibo-oauth2-testing) against them, and
//! keep PKCE, `state` and the BFF's CSRF check on.
//!
//! [deployment guide]: https://github.com/udibo/oauth2/blob/main/docs/production-deployment.md
//! [known limitations]: https://github.com/udibo/oauth2/blob/main/docs/known-limitations.md
#![cfg_attr(docsrs, feature(doc_cfg))]

#[cfg(not(any(feature = "aws-lc-rs", feature = "rust-crypto")))]
compile_error!(
    "udibo-oauth2 needs a crypto backend: enable the `aws-lc-rs` feature (the default) or, for wasm32, `rust-crypto`"
);

pub mod authority;
#[cfg(feature = "authorization")]
#[cfg_attr(docsrs, doc(cfg(feature = "authorization")))]
pub mod authorization;
pub mod basic_auth;
#[cfg(feature = "bff")]
#[cfg_attr(docsrs, doc(cfg(feature = "bff")))]
pub mod bff;
#[cfg(any(feature = "client", feature = "bff"))]
mod challenge;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod client;
pub mod clock;
pub mod crypto;
#[cfg(feature = "resource")]
#[cfg_attr(docsrs, doc(cfg(feature = "resource")))]
pub mod dpop;
pub mod error;
pub mod models;
pub mod pkce;
#[cfg(feature = "public-suffix")]
#[cfg_attr(docsrs, doc(cfg(feature = "public-suffix")))]
pub mod public_suffix;
#[cfg(feature = "resource")]
#[cfg_attr(docsrs, doc(cfg(feature = "resource")))]
pub mod resource;
pub mod scope;
pub mod secret;
#[cfg(any(feature = "resource", feature = "authorization"))]
#[cfg_attr(docsrs, doc(cfg(any(feature = "resource", feature = "authorization"))))]
pub mod services;
#[cfg(any(feature = "resource", feature = "client", feature = "reqwest"))]
#[cfg_attr(
    docsrs,
    doc(cfg(any(feature = "resource", feature = "client", feature = "reqwest")))
)]
pub mod transport;
mod types;
pub mod url;

pub use types::OAuth2Types;

/// The HTTP request type the framework's handlers take.
pub type Request = http::Request<bytes::Bytes>;

/// The HTTP response type the framework's handlers return.
pub type Response = http::Response<bytes::Bytes>;
