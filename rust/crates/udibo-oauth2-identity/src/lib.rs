//! Sign-in, multi-factor authentication, passkeys, external identity providers
//! and account migration for an application that hosts its own
//! [`udibo_oauth2`] authorization server.
//!
//! Every flow runs over stores your application owns: a trait per store, with
//! in-memory implementations for tests and a contract suite in
//! [`udibo-oauth2-testing`](https://docs.rs/udibo-oauth2-testing) that proves
//! yours. Establishing a session after a successful sign-in is your
//! application's job, so the crate fits any session design.
//!
//! # Example
//!
//! Password credentials are PBKDF2-SHA-256 with the work factor stored beside
//! the hash, so a credential minted under an older default still verifies and
//! reports that it needs rehashing.
//!
//! ```
//! use udibo_oauth2_identity::password::{PasswordHasher, PasswordIdentityService};
//!
//! # futures_executor::block_on(async {
//! let passwords = PasswordIdentityService::new();
//! let credential = passwords.hash("correct horse battery staple").await;
//! assert!(passwords.verify("correct horse battery staple", &credential).await);
//! assert!(!passwords.verify("wrong", &credential).await);
//! assert!(!passwords.needs_rehash(&credential));
//! # });
//! ```
//!
//! # Where to start
//!
//! | You want | Start with |
//! | --- | --- |
//! | Sign-up, password sign-in, reset, email verification and account unlock | [`service::IdentityService`] over your [`service::IdentityUserStore`] |
//! | Email codes and sign-in links | [`IdentityService`](service::IdentityService) with [`otp`] and [`token_flow`], delivered through [`delivery`] |
//! | TOTP and recovery codes | [`mfa::MfaService`] |
//! | Passkeys (WebAuthn) as a first or second factor | [`passkeys`] |
//! | Sign in with Google, Apple, GitHub or any OpenID provider | [`external`] |
//! | Move users from another system without a password reset | [`migration`] |
//! | Lockout, rate limits, CAPTCHA and breached-password checks | [`lockout`], [`rate_limit`], [`captcha`], [`hibp`] and [`password_policy`] |
//! | End sessions on a credential change, or ask for a recent sign-in | [`session`] |
//! | Answer errors with a stable code a front end can switch on | [`error`] |
//!
//! The guides walk through each flow as code you can copy: [add login over
//! your database], [MFA], [passkeys], [passwordless sign-in], [external
//! sign-in] and [password migration]. [Host an authorization server]
//! connects them to the server's `/authorize` endpoint, and the
//! [`app-with-own-auth` example] uses this crate for its sign-in, sign-up,
//! password reset and email verification pages.
//!
//! # Features
//!
//! The crate always uses the `aws-lc-rs` crypto backend; enable `fips` for its
//! FIPS 140-3 validated module. `argon2`, `bcrypt` and `scrypt` add
//! verifiers for imported password hashes of that kind (see [`migration`]).
//!
//! [add login over your database]: https://github.com/udibo/oauth2/blob/main/rust/docs/guides/add-login.md
//! [MFA]: https://github.com/udibo/oauth2/blob/main/rust/docs/guides/add-mfa.md
//! [passkeys]: https://github.com/udibo/oauth2/blob/main/rust/docs/guides/add-passkeys.md
//! [passwordless sign-in]: https://github.com/udibo/oauth2/blob/main/rust/docs/guides/passwordless.md
//! [external sign-in]: https://github.com/udibo/oauth2/blob/main/rust/docs/guides/social-sign-in.md
//! [password migration]: https://github.com/udibo/oauth2/blob/main/rust/docs/guides/migrate-passwords.md
//! [Host an authorization server]: https://github.com/udibo/oauth2/blob/main/rust/docs/guides/host-an-authorization-server.md
//! [`app-with-own-auth` example]: https://github.com/udibo/oauth2/tree/main/rust/examples/app-with-own-auth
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
#[cfg(test)]
mod text_vectors;

/// Entry points for the fuzz targets in `rust/fuzz`, built only under
/// cargo-fuzz's `--cfg fuzzing`. Not part of the public API.
#[cfg(fuzzing)]
#[doc(hidden)]
pub mod fuzzing {
    use crate::cbor::{Encoding, decode};
    use crate::passkeys::webauthn::{
        der_signature_to_raw, parse_authenticator_data, read_cose_key,
    };

    /// Feeds `input` to the CBOR decoder in both encodings, the
    /// authenticator-data parser, the COSE key reader and the DER signature
    /// converter.
    pub fn passkey_bytes(input: &[u8]) {
        let _ = decode(input, Encoding::Lenient);
        let _ = decode(input, Encoding::Minimal);
        let _ = parse_authenticator_data(input);
        let _ = read_cose_key(input);
        let _ = der_signature_to_raw(input);
    }
}
