//! The Rust conformance harnesses that the language-neutral suite in
//! `conformance/` drives over HTTP (`conformance/HARNESS.md`). This crate is
//! not published.
//!
//! Run the server harness from `rust/` with
//! `cargo run -p udibo-oauth2-conformance --bin harness`, then point the
//! runner at the URL it prints:
//! `pnpm conformance --target <url> --lang rust` from `conformance/runner`.

pub mod clock;
pub mod serve;
pub mod server;
