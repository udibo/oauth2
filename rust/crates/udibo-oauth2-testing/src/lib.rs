//! Test helpers for applications built on [`udibo_oauth2`]: in-memory stores,
//! fixed clocks and token builders.
#![cfg_attr(docsrs, feature(doc_cfg))]

use udibo_oauth2 as _;

#[cfg(not(any(feature = "aws-lc-rs", feature = "rust-crypto")))]
compile_error!(
    "udibo-oauth2-testing needs a crypto backend: enable the `aws-lc-rs` feature (the default) or, for wasm32, `rust-crypto`"
);
