//! Spike for udibo/oauth2#297. Not a crate design: just enough of the
//! TypeScript `PasskeyService` over webauthn-rs-core to test the store
//! contract and cross-language credentials.

pub mod authdata;
pub mod service;
pub mod store;
