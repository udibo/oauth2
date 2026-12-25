//! Runs every Rust code block in `rust/docs/` and the shared `docs/` as a doc
//! test, so the guides stay in step with the crates. Nothing here is public API.
#![cfg_attr(not(doctest), allow(unused_crate_dependencies))]

#[cfg(all(doctest, feature = "aws-lc-rs"))]
mod guides {
    #[doc = include_str!("../../../docs/guides/protect-an-api.md")]
    struct ProtectAnApi;

    #[doc = include_str!("../../../docs/guides/add-sign-in.md")]
    struct AddSignIn;

    #[doc = include_str!("../../../docs/guides/host-an-authorization-server.md")]
    struct HostAnAuthorizationServer;

    #[doc = include_str!("../../../README.md")]
    struct RustOverview;

    #[doc = include_str!("../../udibo-oauth2/README.md")]
    struct CrateOverview;

    #[doc = include_str!("../../udibo-oauth2-axum/README.md")]
    struct AxumCrate;

    #[doc = include_str!("../../udibo-oauth2-identity/README.md")]
    struct IdentityCrate;

    #[doc = include_str!("../../udibo-oauth2-testing/README.md")]
    struct TestingCrate;

    #[doc = include_str!("../../../docs/guides/axum.md")]
    struct Axum;

    #[doc = include_str!("../../../docs/guides/testing.md")]
    struct Testing;

    #[doc = include_str!("../../../docs/guides/run-a-local-identity-provider.md")]
    struct RunALocalIdentityProvider;

    #[doc = include_str!("../../../docs/guides/use-udibo.md")]
    struct UseUdibo;

    #[doc = include_str!("../../../docs/guides/add-login.md")]
    struct AddLogin;

    #[doc = include_str!("../../../docs/guides/add-mfa.md")]
    struct AddMfa;

    #[doc = include_str!("../../../docs/guides/add-passkeys.md")]
    struct AddPasskeys;

    #[doc = include_str!("../../../docs/guides/passwordless.md")]
    struct Passwordless;

    #[doc = include_str!("../../../docs/guides/social-sign-in.md")]
    struct SocialSignIn;

    #[doc = include_str!("../../../docs/guides/migrate-passwords.md")]
    struct MigratePasswords;

    #[doc = include_str!("../../../docs/guides/adopt-with-your-current-provider.md")]
    struct AdoptWithYourCurrentProvider;

    #[doc = include_str!("../../../docs/quickstart.md")]
    struct Quickstart;

    #[doc = include_str!("../../../docs/extension-points.md")]
    struct ExtensionPoints;

    #[doc = include_str!("../../../docs/stability.md")]
    struct Stability;

    #[doc = include_str!("../../../../docs/production-deployment.md")]
    struct SharedProductionDeployment;

    #[doc = include_str!("../../../../docs/hardening-checklist.md")]
    struct SharedHardeningChecklist;

    #[doc = include_str!("../../../../docs/deploy-across-environments.md")]
    struct SharedDeployAcrossEnvironments;

    #[doc = include_str!("../../../../docs/change-signing-algorithms.md")]
    struct SharedChangeSigningAlgorithms;

    #[doc = include_str!("../../../../docs/recover-from-partial-failures.md")]
    struct SharedRecoverFromPartialFailures;

    #[doc = include_str!("../../../../docs/known-limitations.md")]
    struct SharedKnownLimitations;
}
