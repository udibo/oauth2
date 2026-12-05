//! Test helpers for applications built on [`udibo_oauth2`]: in-memory stores,
//! fixed clocks and token builders.
#![cfg_attr(docsrs, feature(doc_cfg))]

#[cfg(feature = "bff")]
#[cfg_attr(docsrs, doc(cfg(feature = "bff")))]
pub mod bff;
pub mod contract;
#[cfg(feature = "identity")]
#[cfg_attr(docsrs, doc(cfg(feature = "identity")))]
pub mod identity;
mod memory;
#[cfg(feature = "identity")]
#[cfg_attr(docsrs, doc(cfg(feature = "identity")))]
pub mod passkeys;

pub use memory::*;

#[cfg(not(any(feature = "aws-lc-rs", feature = "rust-crypto")))]
compile_error!(
    "udibo-oauth2-testing needs a crypto backend: enable the `aws-lc-rs` feature (the default) or, for wasm32, `rust-crypto`"
);
