//! [axum](https://docs.rs/axum) adapters for [`udibo_oauth2`]: extractors and
//! layers for a resource server, routes for backend-for-frontend sessions,
//! routes for an authorization server, and routes for the identity password
//! flows.
//!
//! # Example
//!
//! An API whose `/me` route needs a token with the `profile` scope. The
//! token reader answers from a map so the example runs on its own; in
//! production it is a [`JwksTokenReader`](udibo_oauth2::resource::JwksTokenReader)
//! or an [`IntrospectionTokenReader`](udibo_oauth2::resource::IntrospectionTokenReader).
//!
//! ```
//! # #[cfg(feature = "resource")]
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use std::borrow::Cow;
//! use std::collections::HashMap;
//! use std::sync::Arc;
//!
//! use axum::Router;
//! use axum::body::Body;
//! use axum::routing::get;
//! use tower::ServiceExt as _;
//! use udibo_oauth2::OAuth2Types;
//! use udibo_oauth2::error::ServiceError;
//! use udibo_oauth2::models::{Client, Token, User};
//! use udibo_oauth2::resource::ResourceServer;
//! use udibo_oauth2::services::{ResourceContext, StaticResolver, TokenReader, async_trait};
//! use udibo_oauth2_axum::resource::{Protect, Protected};
//!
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
//! #[async_trait]
//! impl TokenReader<Api> for Tokens {
//!     async fn get_token(&self, value: &str) -> Result<Option<Token<Api>>, ServiceError> {
//!         Ok(self.0.get(value).cloned())
//!     }
//! }
//! impl ResourceContext<Api> for Tokens {
//!     type TokenReader = Self;
//!     fn token_reader(&self) -> &Self { self }
//! }
//!
//! async fn me(Protected(token): Protected<Api>) -> String {
//!     token.user().map(|user| user.0.clone()).unwrap_or_default()
//! }
//!
//! let mut token = Token::new("token-1", ApiClient("web".into()));
//! token.user = Some(ApiUser("ada".into()));
//! token.scope = Some("profile".parse()?);
//! let tokens = Tokens(HashMap::from([("token-1", token)]));
//! let server = Arc::new(ResourceServer::new(StaticResolver::new(tokens)));
//! let app = Router::new()
//!     .route("/me", get(me))
//!     .layer(Protect::new(server).with_scope("profile".parse()?));
//!
//! # tokio::runtime::Builder::new_current_thread().build()?.block_on(async {
//! let request = http::Request::get("/me")
//!     .header("host", "localhost")
//!     .header("authorization", "Bearer token-1")
//!     .body(Body::empty())?;
//! assert_eq!(app.clone().oneshot(request).await?.status(), 200);
//!
//! // No token: 401 with a WWW-Authenticate challenge (RFC 6750).
//! let request = http::Request::get("/me").header("host", "localhost").body(Body::empty())?;
//! assert_eq!(app.oneshot(request).await?.status(), 401);
//! # Ok::<_, Box<dyn std::error::Error>>(())
//! # })?;
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "resource"))]
//! # fn main() {}
//! ```
//!
//! # Modules
//!
//! | Module | Feature | Holds |
//! | --- | --- | --- |
//! | [`resource`] | `resource` | `Protect` and `Require` layers and the `Protected` extractor |
//! | [`bff`] | `bff` | `BffRoutes`: the `/auth` routes, a `protect` middleware and a streaming `proxy` to a separate API |
//! | [`authorization`] | `authorization` | `AuthorizationRoutes`: every authorization server endpoint as a router |
//! | [`identity`] | `identity` | Routes for the password flows of [`udibo-oauth2-identity`](https://docs.rs/udibo-oauth2-identity) |
//!
//! Each module's page has an example of mounting it, and the guides walk
//! through whole programs: [protect an API], [sign users in with a
//! backend-for-frontend] and [host an authorization server].
//!
//! Every adapter refuses a request whose target names another host than its
//! `Host` header with 400 `invalid_request`
//! ([`check_request_authority`](udibo_oauth2::authority::check_request_authority))
//! before the server resolves its context.
//!
//! [protect an API]: https://github.com/udibo/oauth2/blob/main/rust/docs/guides/protect-an-api.md
//! [sign users in with a backend-for-frontend]: https://github.com/udibo/oauth2/blob/main/rust/docs/guides/add-sign-in.md
//! [host an authorization server]: https://github.com/udibo/oauth2/blob/main/rust/docs/guides/host-an-authorization-server.md
#![cfg_attr(docsrs, feature(doc_cfg))]

use udibo_oauth2 as _;

#[cfg(not(any(feature = "aws-lc-rs", feature = "rust-crypto")))]
compile_error!(
    "udibo-oauth2-axum needs a crypto backend: enable the `aws-lc-rs` feature (the default) or, for wasm32, `rust-crypto`"
);

#[cfg(feature = "authorization")]
#[cfg_attr(docsrs, doc(cfg(feature = "authorization")))]
pub mod authorization;
#[cfg(feature = "bff")]
#[cfg_attr(docsrs, doc(cfg(feature = "bff")))]
pub mod bff;
#[cfg(any(
    feature = "authorization",
    feature = "resource",
    feature = "bff",
    feature = "identity"
))]
mod body;
#[cfg(feature = "identity")]
#[cfg_attr(docsrs, doc(cfg(feature = "identity")))]
pub mod identity;
#[cfg(feature = "resource")]
#[cfg_attr(docsrs, doc(cfg(feature = "resource")))]
pub mod resource;
