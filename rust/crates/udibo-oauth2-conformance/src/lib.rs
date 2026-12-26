//! The Rust conformance harnesses that the language-neutral suite in
//! `conformance/` drives over HTTP (`conformance/HARNESS.md`). This crate is
//! not published.
//!
//! Run the server harness from `rust/` with
//! `cargo run -p udibo-oauth2-conformance --bin harness`, then point the
//! runner at the URL it prints:
//! `pnpm conformance --target <url> --lang rust` from `conformance/runner`.
//! The client harness runs the same way with `--bin client-harness` and
//! `--client-target <url>`, and the BFF harness with `--bin bff-harness`
//! and `--bff-target <url>`, and the identity harness with
//! `--bin identity-harness` and `--identity-target <url>`.

pub mod bff;
pub mod client;
pub mod clock;
mod control;
pub mod identity;
mod log;
pub mod serve;
pub mod server;
