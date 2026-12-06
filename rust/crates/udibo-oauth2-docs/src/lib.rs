//! Runs every Rust code block in `rust/docs/` as a doc test, so the guides
//! stay in step with the crates. Nothing here is public API.
#![cfg_attr(not(doctest), allow(unused_crate_dependencies))]

#[cfg(all(doctest, feature = "aws-lc-rs"))]
#[doc = include_str!("../../../docs/guides/protect-an-api.md")]
struct ProtectAnApi;

#[cfg(all(doctest, feature = "aws-lc-rs"))]
#[doc = include_str!("../../../docs/guides/add-sign-in.md")]
struct AddSignIn;

#[cfg(all(doctest, feature = "aws-lc-rs"))]
#[doc = include_str!("../../../docs/guides/host-an-authorization-server.md")]
struct HostAnAuthorizationServer;

#[cfg(all(doctest, feature = "aws-lc-rs"))]
#[doc = include_str!("../../../docs/guides/testing.md")]
struct Testing;

#[cfg(all(doctest, feature = "aws-lc-rs"))]
#[doc = include_str!("../../../docs/guides/run-a-local-identity-provider.md")]
struct RunALocalIdentityProvider;

#[cfg(all(doctest, feature = "aws-lc-rs"))]
#[doc = include_str!("../../../docs/guides/use-udibo.md")]
struct UseUdibo;

#[cfg(all(doctest, feature = "aws-lc-rs"))]
#[doc = include_str!("../../../docs/guides/add-login.md")]
struct AddLogin;

#[cfg(all(doctest, feature = "aws-lc-rs"))]
#[doc = include_str!("../../../docs/guides/add-mfa.md")]
struct AddMfa;

#[cfg(all(doctest, feature = "aws-lc-rs"))]
#[doc = include_str!("../../../docs/guides/add-passkeys.md")]
struct AddPasskeys;

#[cfg(all(doctest, feature = "aws-lc-rs"))]
#[doc = include_str!("../../../docs/guides/passwordless.md")]
struct Passwordless;

#[cfg(all(doctest, feature = "aws-lc-rs"))]
#[doc = include_str!("../../../docs/guides/social-sign-in.md")]
struct SocialSignIn;

#[cfg(all(doctest, feature = "aws-lc-rs"))]
#[doc = include_str!("../../../docs/guides/migrate-passwords.md")]
struct MigratePasswords;
