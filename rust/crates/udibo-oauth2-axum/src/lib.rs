//! [axum](https://docs.rs/axum) adapters for [`udibo_oauth2`]: routes for the
//! authorization server and backend-for-frontend sessions, and extractors for
//! the resource server, and routes for the identity password flows. Enable
//! the `resource`, `authorization`, `bff` or `identity` feature for each.
//!
//! Every adapter refuses a request whose target names another host than its
//! `Host` header with 400 `invalid_request`
//! ([`check_request_authority`](udibo_oauth2::authority::check_request_authority))
//! before the server resolves its context.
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
