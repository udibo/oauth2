//! Test helpers for applications built on [`udibo_oauth2`]: in-memory stores,
//! a real authorization server reached in-process, a clock you move by hand,
//! BFF session fixtures, and the contract suites your own stores must pass.
//!
//! If your app uses `udibo-oauth2` 0.6, add the matching test helpers. Enable
//! `bff` to [seed a session](https://www.udibo.com/docs/oauth2/rust/guides/testing#seed-a-bff-session).
//!
//! ```toml
//! [dev-dependencies]
//! udibo-oauth2-testing = { version = "0.6", features = ["bff"] }
//! ```
//!
//! # Example
//!
//! [`MemoryAuthorizationServer`](server::MemoryAuthorizationServer) is the
//! crate's real authorization server over the in-memory stores. It is an
//! [`HttpClient`](udibo_oauth2::transport::HttpClient), so the code under test
//! takes it in place of its HTTP client, and a [`ManualClock`](clock::ManualClock)
//! makes token expiry a line in the test instead of a sleep.
//!
//! ```
//! use std::borrow::Cow;
//! use std::sync::Arc;
//! use std::time::{Duration, SystemTime};
//!
//! use bytes::Bytes;
//! use futures_executor::block_on;
//! use udibo_oauth2::OAuth2Types;
//! use udibo_oauth2::basic_auth::encode_basic_auth;
//! use udibo_oauth2::models::{Client, GrantType, User};
//! use udibo_oauth2::transport::{HttpClient, HttpLimits};
//! use udibo_oauth2_testing::clock::ManualClock;
//! use udibo_oauth2_testing::server::MemoryAuthorizationServer;
//!
//! #[derive(Clone, Debug)]
//! struct Service;
//! impl Client for Service {
//!     fn id(&self) -> &str { "service" }
//!     fn grants(&self) -> &[GrantType] { &[GrantType::ClientCredentials] }
//! }
//! #[derive(Clone, Debug)]
//! struct Person;
//! impl User for Person {
//!     fn id(&self) -> Cow<'_, str> { Cow::Borrowed("person") }
//! }
//! #[derive(Clone, Debug)]
//! struct App;
//! impl OAuth2Types for App {
//!     type Client = Service;
//!     type User = Person;
//! }
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let clock = Arc::new(ManualClock::new(SystemTime::now()));
//! let oauth = MemoryAuthorizationServer::<App>::builder()
//!     .clock(clock.clone())
//!     .client(Service, Some("secret"), None)
//!     .build()?;
//!
//! let request = http::Request::post("http://localhost/token")
//!     .header("content-type", "application/x-www-form-urlencoded")
//!     .header("authorization", encode_basic_auth("service", "secret"))
//!     .body(Bytes::from_static(b"grant_type=client_credentials"))?;
//! let limits = HttpLimits::new(Duration::from_secs(5), 1 << 20);
//! let response = block_on(oauth.send(request, limits))?;
//! assert_eq!(response.status(), 200);
//!
//! // Two hours later, past the default one-hour access token lifetime.
//! clock.advance(Duration::from_secs(2 * 3600));
//! # Ok(())
//! # }
//! ```
//!
//! # Features
//!
//! | Feature | Adds |
//! | --- | --- |
//! | (none) | In-memory stores, [`MemoryAuthorizationServer`](server::MemoryAuthorizationServer), [`ManualClock`](clock::ManualClock), the server-side [contract suites](contract) |
//! | `client` | Contract suites for the client's token and sign-in storage |
//! | `bff` | `create_test_session` and the BFF session store suite |
//! | `identity` | Contract suites and fixtures for the `udibo-oauth2-identity` stores |
//! | `tenant` | `FakeTenant`, a stand-in for a Udibo Identity tenant |
//!
//! The [test your integration] guide covers each of them, including testing
//! protected routes without an issuer and proving a store you wrote with its
//! contract suite.
//!
//! [test your integration]: https://www.udibo.com/docs/oauth2/rust/guides/testing
#![cfg_attr(docsrs, feature(doc_cfg))]

#[cfg(feature = "bff")]
#[cfg_attr(docsrs, doc(cfg(feature = "bff")))]
pub mod bff;
pub mod clock;
pub mod contract;
#[cfg(feature = "identity")]
#[cfg_attr(docsrs, doc(cfg(feature = "identity")))]
pub mod identity;
mod memory;
#[cfg(feature = "identity")]
#[cfg_attr(docsrs, doc(cfg(feature = "identity")))]
pub mod passkeys;
pub mod server;
#[cfg(feature = "tenant")]
#[cfg_attr(docsrs, doc(cfg(feature = "tenant")))]
pub mod tenant;

pub use memory::*;

#[cfg(not(any(feature = "aws-lc-rs", feature = "rust-crypto")))]
compile_error!(
    "udibo-oauth2-testing needs a crypto backend: enable the `aws-lc-rs` feature (the default) or, for wasm32, `rust-crypto`"
);
