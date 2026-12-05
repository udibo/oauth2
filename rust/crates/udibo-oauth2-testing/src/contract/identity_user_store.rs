//! The `identity-user-store` suite
//! (`conformance/contracts/identity-user-store.yaml`): an
//! [`IdentityUserStore`] keeps each user's lookup keys and credential apart,
//! compares every credential field in its compare-and-set, lets exactly one
//! of several concurrent replacements win, and resets a password in one
//! transaction.
//!
//! Credentials here are stored values, not real password hashes: the suite
//! checks persistence, lookup and conditional writes. Concurrent cases can
//! expose read-then-write races but cannot prove every interleaving.

use std::borrow::Cow;

use udibo_oauth2::models::User;
use udibo_oauth2::services::async_trait;
use udibo_oauth2_identity::password::{PasswordCredential, PasswordHashParams};
use udibo_oauth2_identity::service::{IdentityUserStore, ReplaceCredentialBinding};

use super::Fixture;

/// One fresh test user's sign-up fields and the keys that must find it.
#[derive(Clone, Debug)]
pub struct IdentityUserContractProfile<P> {
    /// Valid sign-up fields for the application.
    pub profile: P,
    /// The identifier [`find_by_identifier`](IdentityUserStore::find_by_identifier)
    /// must resolve for this profile.
    pub identifier: String,
    /// The email [`find_by_email`](IdentityUserStore::find_by_email) must
    /// resolve for this profile.
    pub email: String,
}

impl<P> IdentityUserContractProfile<P> {
    /// A profile with its lookup keys.
    pub fn new(profile: P, identifier: impl Into<String>, email: impl Into<String>) -> Self {
        Self {
            profile,
            identifier: identifier.into(),
            email: email.into(),
        }
    }
}

/// The write [`IdentityUserStoreFixture::fail_next_reset`] makes fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ResetStep {
    /// Replacing the credential.
    Credential,
    /// Dropping the imported hash.
    Legacy,
    /// Revoking the sessions.
    Sessions,
}

/// Builds the store under test and the application-owned setup the
/// `identity-user-store` suite needs, which the store trait does not cover.
#[async_trait]
pub trait IdentityUserStoreFixture: Fixture {
    /// The store type under test.
    type Store: IdentityUserStore;

    /// The store under test.
    fn identity_user_store(&self) -> &Self::Store;

    /// A valid, application-shaped user id that no user has.
    fn unknown_user_id(&self) -> String;

    /// Distinct valid profiles: the same profile for the same `sequence`
    /// (1 or 2).
    fn profile(
        &self,
        sequence: u8,
    ) -> IdentityUserContractProfile<<Self::Store as IdentityUserStore>::Profile>;

    /// Whether the store imports passwords: the suite then seeds imported
    /// hashes through [`set_legacy_credential`](Self::set_legacy_credential)
    /// and checks lookup, clearing, imported upgrades and that a reset drops
    /// the imported hash. Defaults to `false`.
    fn legacy_credentials(&self) -> bool {
        false
    }

    /// Removes the user's native credential, to exercise a compare-and-set
    /// from none.
    async fn remove_credential(&self, user_id: &str);

    /// Changes the user's current email without verifying it.
    async fn set_email(&self, user_id: &str, email: &str);

    /// The stored email-verified flag.
    async fn is_email_verified(&self, user_id: &str) -> bool;

    /// Seeds an imported hash. Needed when
    /// [`legacy_credentials`](Self::legacy_credentials) is `true`; the
    /// default panics.
    async fn set_legacy_credential(&self, user_id: &str, hash: &str) {
        let _ = (user_id, hash);
        panic!("legacy_credentials() is true but set_legacy_credential is not implemented");
    }

    /// Starts a live session for the user and answers its id.
    async fn start_session(&self, user_id: &str) -> String;

    /// Whether the application would still accept the session.
    async fn is_session_live(&self, session_id: &str) -> bool;

    /// Makes the next [`reset_credential`](IdentityUserStore::reset_credential)
    /// fail at `step`, after the other writes have had their chance to run
    /// inside the transaction, to prove no write survives another failing.
    async fn fail_next_reset(&self, step: ResetStep);
}

/// Expands to one test per `identity-user-store` case, in a module named
/// `identity_user_store_contract`, against a fresh fixture from `$fixture`,
/// an [`IdentityUserStoreFixture`]. A second argument, such as
/// `tokio::test`, makes each case an `async fn` under that attribute.
#[macro_export]
macro_rules! run_identity_user_store_contract_tests {
    ($fixture:ty $(, $attribute:meta)?) => {
        $crate::__contract_suite!(
            identity_user_store_contract,
            identity_user_store,
            ($fixture $(, $attribute)?),
            [
                returns_none_for_unknown_lookup_keys,
                creates_distinct_users_and_resolves_each,
                replaces_every_credential_field_without_changing_another_user,
                compares_every_credential_value,
                upgrades_absent_credential_only_once,
                allows_exactly_one_concurrent_replacement,
                resets_credential_and_revokes_every_session,
                changes_nothing_when_reset_fails_at_any_step,
                verifies_only_issued_email_and_is_idempotent,
                upgrades_imported_credential_only_while_its_hash_stands,
                clears_selected_imported_credential_idempotently,
            ]
        );
    };
}

const MISSING: &str = "missing-identity-contract@example.invalid";
const CONCURRENT: usize = 8;

fn credential(hash: &str, salt: &str, params: Option<(&str, u32)>) -> PasswordCredential {
    PasswordCredential::new(
        hash,
        salt,
        params.map(|(algorithm, iterations)| PasswordHashParams::new(algorithm, iterations)),
    )
}

fn original() -> PasswordCredential {
    credential(
        &"11".repeat(32),
        &"22".repeat(16),
        Some(("pbkdf2-sha256", 600_000)),
    )
}

fn replacement() -> PasswordCredential {
    credential(
        &"33".repeat(32),
        &"44".repeat(16),
        Some(("pbkdf2-sha256", 700_000)),
    )
}

fn bare_original() -> PasswordCredential {
    credential(&"11".repeat(32), &"22".repeat(16), None)
}

fn id<U: User>(user: &U) -> String {
    match user.id() {
        Cow::Borrowed(id) => id.to_owned(),
        Cow::Owned(id) => id,
    }
}

async fn create<F: IdentityUserStoreFixture>(fixture: &F, sequence: u8) -> String {
    let user = fixture
        .identity_user_store()
        .create(fixture.profile(sequence).profile, original())
        .await
        .unwrap();
    id(&user)
}

async fn get<F: IdentityUserStoreFixture>(
    fixture: &F,
    user_id: &str,
) -> Option<PasswordCredential> {
    fixture
        .identity_user_store()
        .get_credential(user_id)
        .await
        .unwrap()
}

async fn replace<F: IdentityUserStoreFixture>(
    fixture: &F,
    user_id: &str,
    expected: Option<&PasswordCredential>,
    credential: PasswordCredential,
    binding: ReplaceCredentialBinding,
) -> bool {
    fixture
        .identity_user_store()
        .replace_credential(user_id, expected, credential, binding)
        .await
        .unwrap()
}

async fn legacy<F: IdentityUserStoreFixture>(fixture: &F, user_id: &str) -> Option<String> {
    fixture
        .identity_user_store()
        .get_legacy_credential(user_id)
        .await
        .unwrap()
}

/// Answers `None` for unknown lookup keys and credentials.
/// [contract:identity-user-store/returns-undefined-unknown-lookup-keys]
pub async fn returns_none_for_unknown_lookup_keys<F: IdentityUserStoreFixture>(fixture: &F) {
    let store = fixture.identity_user_store();
    assert!(store.find_by_identifier(MISSING).await.unwrap().is_none());
    assert!(store.find_by_email(MISSING).await.unwrap().is_none());
    assert_eq!(get(fixture, &fixture.unknown_user_id()).await, None);
}

/// Creates distinct users and resolves each profile's lookup keys.
/// [contract:identity-user-store/creates-distinct-users-resolves-each]
pub async fn creates_distinct_users_and_resolves_each<F: IdentityUserStoreFixture>(fixture: &F) {
    let first = create(fixture, 1).await;
    let second = create(fixture, 2).await;
    assert!(!first.is_empty() && !second.is_empty());
    assert_ne!(first, second, "distinct users must have distinct ids");
    let store = fixture.identity_user_store();
    for (sequence, user_id) in [(1, &first), (2, &second)] {
        let profile = fixture.profile(sequence);
        assert_eq!(
            store
                .find_by_identifier(&profile.identifier)
                .await
                .unwrap()
                .map(|user| id(&user))
                .as_ref(),
            Some(user_id)
        );
        assert_eq!(
            store
                .find_by_email(&profile.email)
                .await
                .unwrap()
                .map(|user| id(&user))
                .as_ref(),
            Some(user_id)
        );
        assert_eq!(get(fixture, user_id).await, Some(original()));
    }
}

/// Replaces every credential field without changing another user.
/// [contract:identity-user-store/replaces-every-credential-field-without]
pub async fn replaces_every_credential_field_without_changing_another_user<
    F: IdentityUserStoreFixture,
>(
    fixture: &F,
) {
    let first = create(fixture, 1).await;
    let second = create(fixture, 2).await;
    let store = fixture.identity_user_store();
    store.set_credential(&first, replacement()).await.unwrap();
    assert_eq!(get(fixture, &first).await, Some(replacement()));
    assert_eq!(get(fixture, &second).await, Some(original()));
    store.set_credential(&first, bare_original()).await.unwrap();
    assert_eq!(get(fixture, &first).await, Some(bare_original()));
}

/// Compares credential values, including every parameter and absent params.
/// [contract:identity-user-store/compares-credential-values-including-every]
pub async fn compares_every_credential_value<F: IdentityUserStoreFixture>(fixture: &F) {
    let user = create(fixture, 1).await;
    let base = original();
    let mismatches = [
        credential(
            &replacement().hash,
            &base.salt,
            Some(("pbkdf2-sha256", 600_000)),
        ),
        credential(
            &base.hash,
            &replacement().salt,
            Some(("pbkdf2-sha256", 600_000)),
        ),
        credential(&base.hash, &base.salt, Some(("other", 600_000))),
        credential(&base.hash, &base.salt, Some(("pbkdf2-sha256", 600_001))),
        bare_original(),
    ];
    for expected in &mismatches {
        assert!(
            !replace(
                fixture,
                &user,
                Some(expected),
                replacement(),
                ReplaceCredentialBinding::none()
            )
            .await,
            "{expected:?} must not match"
        );
        assert_eq!(
            get(fixture, &user).await,
            Some(original()),
            "a failed compare-and-set must preserve the winner"
        );
    }
    assert!(
        replace(
            fixture,
            &user,
            Some(&original()),
            replacement(),
            ReplaceCredentialBinding::none()
        )
        .await
    );
    assert_eq!(get(fixture, &user).await, Some(replacement()));
    assert!(
        !replace(
            fixture,
            &user,
            Some(&original()),
            original(),
            ReplaceCredentialBinding::none()
        )
        .await
    );
    assert_eq!(
        get(fixture, &user).await,
        Some(replacement()),
        "read after a lost compare-and-set must see the committed credential"
    );
    fixture
        .identity_user_store()
        .set_credential(&user, bare_original())
        .await
        .unwrap();
    assert!(
        replace(
            fixture,
            &user,
            Some(&bare_original()),
            replacement(),
            ReplaceCredentialBinding::none()
        )
        .await
    );
}

/// Upgrades an absent credential only once among concurrent upgrades.
/// [contract:identity-user-store/upgrades-absent-credential-only-once]
pub async fn upgrades_absent_credential_only_once<F: IdentityUserStoreFixture>(fixture: &F) {
    let user = create(fixture, 1).await;
    fixture.remove_credential(&user).await;
    assert_eq!(get(fixture, &user).await, None);
    let results = futures_util::future::join_all((0..CONCURRENT).map(|_| {
        replace(
            fixture,
            &user,
            None,
            replacement(),
            ReplaceCredentialBinding::none(),
        )
    }))
    .await;
    assert_eq!(
        results.iter().filter(|won| **won).count(),
        1,
        "exactly one concurrent imported upgrade may win"
    );
    assert_eq!(get(fixture, &user).await, Some(replacement()));
}

/// Allows exactly one concurrent replacement of the same credential.
/// [contract:identity-user-store/allows-exactly-concurrent-replacement-same]
pub async fn allows_exactly_one_concurrent_replacement<F: IdentityUserStoreFixture>(fixture: &F) {
    let user = create(fixture, 1).await;
    let other = create(fixture, 2).await;
    let candidates: Vec<PasswordCredential> = (0..CONCURRENT)
        .map(|index| {
            let mut candidate = replacement();
            candidate.hash = format!("{:02x}", index + 5).repeat(32);
            candidate
        })
        .collect();
    let original = original();
    let results = futures_util::future::join_all(candidates.iter().map(|candidate| {
        replace(
            fixture,
            &user,
            Some(&original),
            candidate.clone(),
            ReplaceCredentialBinding::none(),
        )
    }))
    .await;
    assert_eq!(
        results.iter().filter(|won| **won).count(),
        1,
        "exactly one concurrent replacement may win"
    );
    let winner = results.iter().position(|won| *won).unwrap();
    assert_eq!(get(fixture, &user).await, Some(candidates[winner].clone()));
    assert_eq!(get(fixture, &other).await, Some(original));
}

struct ResetSetup {
    user: String,
    other: String,
    sessions: [String; 2],
    other_session: String,
}

async fn reset_setup<F: IdentityUserStoreFixture>(fixture: &F) -> ResetSetup {
    let user = create(fixture, 1).await;
    let other = create(fixture, 2).await;
    if fixture.legacy_credentials() {
        fixture
            .set_legacy_credential(&user, "imported-hash-one")
            .await;
    }
    let sessions = [
        fixture.start_session(&user).await,
        fixture.start_session(&user).await,
    ];
    let other_session = fixture.start_session(&other).await;
    ResetSetup {
        user,
        other,
        sessions,
        other_session,
    }
}

async fn liveness<F: IdentityUserStoreFixture>(fixture: &F, sessions: &[String; 2]) -> [bool; 2] {
    [
        fixture.is_session_live(&sessions[0]).await,
        fixture.is_session_live(&sessions[1]).await,
    ]
}

/// Resets the credential and revokes every session of the user, and only
/// that user.
/// [contract:identity-user-store/resets-credential-revokes-every-session]
pub async fn resets_credential_and_revokes_every_session<F: IdentityUserStoreFixture>(fixture: &F) {
    let setup = reset_setup(fixture).await;
    let store = fixture.identity_user_store();
    assert_eq!(
        store
            .reset_credential(&setup.user, replacement())
            .await
            .unwrap(),
        2,
        "reset_credential must report the sessions it revoked"
    );
    assert_eq!(get(fixture, &setup.user).await, Some(replacement()));
    assert_eq!(
        liveness(fixture, &setup.sessions).await,
        [false, false],
        "reset_credential revokes every session of the user"
    );
    if fixture.legacy_credentials() {
        assert_eq!(
            legacy(fixture, &setup.user).await,
            None,
            "reset_credential drops the imported hash"
        );
    }
    assert_eq!(get(fixture, &setup.other).await, Some(original()));
    assert!(
        fixture.is_session_live(&setup.other_session).await,
        "reset_credential must not revoke another user's sessions"
    );
    assert_eq!(
        store
            .reset_credential(&setup.user, replacement())
            .await
            .unwrap(),
        0
    );
}

/// Changes nothing when the reset fails at any one of its steps; each step
/// runs against a fresh fixture.
/// [contract:identity-user-store/changes-nothing-reset-fails-step]
pub async fn changes_nothing_when_reset_fails_at_any_step<F: IdentityUserStoreFixture>(
    fixture: &F,
) {
    let steps: &[ResetStep] = if fixture.legacy_credentials() {
        &[
            ResetStep::Credential,
            ResetStep::Legacy,
            ResetStep::Sessions,
        ]
    } else {
        &[ResetStep::Credential, ResetStep::Sessions]
    };
    for (index, step) in steps.iter().enumerate() {
        let fresh;
        let fixture = if index == 0 {
            fixture
        } else {
            fresh = F::new().await;
            &fresh
        };
        let setup = reset_setup(fixture).await;
        fixture.fail_next_reset(*step).await;
        assert!(
            fixture
                .identity_user_store()
                .reset_credential(&setup.user, replacement())
                .await
                .is_err(),
            "reset_credential must fail when fail_next_reset({step:?}) injected a failure"
        );
        assert_eq!(
            get(fixture, &setup.user).await,
            Some(original()),
            "a reset failing at {step:?} must leave the credential unchanged"
        );
        assert_eq!(
            liveness(fixture, &setup.sessions).await,
            [true, true],
            "a reset failing at {step:?} must leave the sessions live"
        );
        if fixture.legacy_credentials() {
            assert_eq!(
                legacy(fixture, &setup.user).await.as_deref(),
                Some("imported-hash-one"),
                "a reset failing at {step:?} must leave the imported hash in place"
            );
        }
    }
}

/// Verifies only the issued-for email, and is idempotent.
/// [contract:identity-user-store/verifies-only-issued-email-idempotent]
pub async fn verifies_only_issued_email_and_is_idempotent<F: IdentityUserStoreFixture>(
    fixture: &F,
) {
    let user = create(fixture, 1).await;
    let other = create(fixture, 2).await;
    let original_email = fixture.profile(1).email;
    let changed = "changed-identity-contract@example.invalid";
    let store = fixture.identity_user_store();
    assert!(!fixture.is_email_verified(&user).await);
    fixture.set_email(&user, changed).await;
    store
        .mark_email_verified(&user, Some(&original_email))
        .await
        .unwrap();
    assert!(
        !fixture.is_email_verified(&user).await,
        "a token for an old email must not verify the new email"
    );
    store
        .mark_email_verified(&user, Some(changed))
        .await
        .unwrap();
    store
        .mark_email_verified(&user, Some(changed))
        .await
        .unwrap();
    assert!(fixture.is_email_verified(&user).await);
    assert!(!fixture.is_email_verified(&other).await);
}

/// Upgrades an imported credential only while its imported hash stands.
/// Runs only for a fixture with `legacy_credentials`.
/// [contract:identity-user-store/upgrades-imported-credential-only-imported]
pub async fn upgrades_imported_credential_only_while_its_hash_stands<
    F: IdentityUserStoreFixture,
>(
    fixture: &F,
) {
    if !fixture.legacy_credentials() {
        return;
    }
    let user = create(fixture, 1).await;
    fixture.remove_credential(&user).await;
    fixture
        .set_legacy_credential(&user, "imported-hash-one")
        .await;
    assert!(
        !replace(
            fixture,
            &user,
            None,
            replacement(),
            ReplaceCredentialBinding::legacy("imported-hash-two")
        )
        .await,
        "an imported upgrade must not outlive its imported hash"
    );
    fixture
        .identity_user_store()
        .clear_legacy_credential(&user)
        .await
        .unwrap();
    assert!(
        !replace(
            fixture,
            &user,
            None,
            replacement(),
            ReplaceCredentialBinding::legacy("imported-hash-one")
        )
        .await,
        "an imported upgrade must not outlive its imported hash"
    );
    assert_eq!(get(fixture, &user).await, None);
    fixture
        .set_legacy_credential(&user, "imported-hash-one")
        .await;
    assert!(
        replace(
            fixture,
            &user,
            None,
            replacement(),
            ReplaceCredentialBinding::legacy("imported-hash-one")
        )
        .await
    );
    assert_eq!(get(fixture, &user).await, Some(replacement()));
}

/// Clears the selected imported credential, and is idempotent. Runs only for
/// a fixture with `legacy_credentials`.
/// [contract:identity-user-store/clears-selected-imported-credential-idempotent]
pub async fn clears_selected_imported_credential_idempotently<F: IdentityUserStoreFixture>(
    fixture: &F,
) {
    if !fixture.legacy_credentials() {
        return;
    }
    let user = create(fixture, 1).await;
    let other = create(fixture, 2).await;
    assert_eq!(legacy(fixture, &user).await, None);
    fixture
        .set_legacy_credential(&user, "imported-hash-one")
        .await;
    fixture
        .set_legacy_credential(&other, "imported-hash-two")
        .await;
    assert_eq!(
        legacy(fixture, &user).await.as_deref(),
        Some("imported-hash-one")
    );
    let store = fixture.identity_user_store();
    store.clear_legacy_credential(&user).await.unwrap();
    store.clear_legacy_credential(&user).await.unwrap();
    assert_eq!(legacy(fixture, &user).await, None);
    assert_eq!(
        legacy(fixture, &other).await.as_deref(),
        Some("imported-hash-two")
    );
    assert_eq!(get(fixture, &user).await, Some(original()));
}
