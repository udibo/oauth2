//! OAuth 2.0 and OpenID Connect for Rust, with the same protocol behavior as the
//! [`@udibo/oauth2`](https://github.com/udibo/oauth2/tree/main/typescript)
//! TypeScript package.
//!
//! # Features
//!
//! Each role is a feature, so an application compiles only what it uses:
//! `resource`, `authorization`, `client`, `bff`, `public-suffix` and
//! `reqwest`.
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
