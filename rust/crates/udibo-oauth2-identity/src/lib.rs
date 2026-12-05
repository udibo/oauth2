//! Sign-in, multi-factor authentication, passkeys, external identity providers
//! and account migration on top of [`udibo_oauth2`]'s authorization server.
//!
//! Identity always uses the `aws-lc-rs` crypto backend; enable `fips` for its
//! FIPS 140-3 validated module.
#![cfg_attr(docsrs, feature(doc_cfg))]

mod cbor;
mod encoding;

pub mod captcha;
pub mod delivery;
pub mod error;
pub mod events;
pub mod external;
pub mod hibp;
pub mod identifier;
pub mod lockout;
pub mod mfa;
pub mod migration;
pub mod otp;
pub mod passkeys;
pub mod password;
pub mod password_policy;
pub mod rate_limit;
pub mod service;
pub mod session;
pub mod sign_in_link_binding;
pub mod token_flow;

#[cfg(test)]
mod test_support;
