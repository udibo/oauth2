//! Runs every Rust code block in `rust/docs/` and the shared `docs/` as a doc
//! test, so the guides stay in step with the crates. Nothing here is public API.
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
#[doc = include_str!("../../../README.md")]
struct RustOverview;

#[cfg(all(doctest, feature = "aws-lc-rs"))]
#[doc = include_str!("../../udibo-oauth2/README.md")]
struct CrateOverview;

#[cfg(all(doctest, feature = "aws-lc-rs"))]
#[doc = include_str!("../../udibo-oauth2-axum/README.md")]
struct AxumCrate;

#[cfg(all(doctest, feature = "aws-lc-rs"))]
#[doc = include_str!("../../udibo-oauth2-identity/README.md")]
struct IdentityCrate;

#[cfg(all(doctest, feature = "aws-lc-rs"))]
#[doc = include_str!("../../udibo-oauth2-testing/README.md")]
struct TestingCrate;

#[cfg(all(doctest, feature = "aws-lc-rs"))]
#[doc = include_str!("../../../docs/guides/axum.md")]
struct Axum;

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

#[cfg(all(doctest, feature = "aws-lc-rs"))]
#[doc = include_str!("../../../docs/guides/adopt-with-your-current-provider.md")]
struct AdoptWithYourCurrentProvider;

#[cfg(all(doctest, feature = "aws-lc-rs"))]
#[doc = include_str!("../../../docs/quickstart.md")]
struct Quickstart;

#[cfg(all(doctest, feature = "aws-lc-rs"))]
#[doc = include_str!("../../../docs/extension-points.md")]
struct ExtensionPoints;

#[cfg(all(doctest, feature = "aws-lc-rs"))]
#[doc = include_str!("../../../docs/stability.md")]
struct Stability;

#[cfg(all(doctest, feature = "aws-lc-rs"))]
#[doc = include_str!("../../../../docs/production-deployment.md")]
struct SharedProductionDeployment;

#[cfg(all(doctest, feature = "aws-lc-rs"))]
#[doc = include_str!("../../../../docs/hardening-checklist.md")]
struct SharedHardeningChecklist;

#[cfg(all(doctest, feature = "aws-lc-rs"))]
#[doc = include_str!("../../../../docs/deploy-across-environments.md")]
struct SharedDeployAcrossEnvironments;

#[cfg(all(doctest, feature = "aws-lc-rs"))]
#[doc = include_str!("../../../../docs/change-signing-algorithms.md")]
struct SharedChangeSigningAlgorithms;

#[cfg(all(doctest, feature = "aws-lc-rs"))]
#[doc = include_str!("../../../../docs/recover-from-partial-failures.md")]
struct SharedRecoverFromPartialFailures;

#[cfg(all(doctest, feature = "aws-lc-rs"))]
#[doc = include_str!("../../../../docs/known-limitations.md")]
struct SharedKnownLimitations;
