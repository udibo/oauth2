//! The `passkey-store` and `passkey-challenge-store` suites
//! (`conformance/contracts/passkey-store.yaml`,
//! `passkey-challenge-store.yaml`): a [`PasskeyStore`] keeps credential ids
//! unique, holds the per-user cap and records a use only while the sign
//! count it was read with still stands; a [`PasskeyChallengeStore`] hands
//! each challenge out once.
//!
//! The race cases issue overlapping calls; a store that reads, awaits, then
//! writes fails them in practice, though a lucky interleaving can pass once.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use udibo_oauth2::clock::{Clock, SystemClock};
use udibo_oauth2_identity::passkeys::{
    Passkey, PasskeyAddResult, PasskeyCeremonyKind, PasskeyChallenge, PasskeyChallengeStore,
    PasskeyStore, PasskeyUse,
};

use super::{CONCURRENT_CALLERS, Fixture, race};

/// Builds the store under test for the `passkey-store` suite.
pub trait PasskeyStoreFixture: Fixture {
    /// The store under test, fresh and empty for each case.
    fn passkey_store(&self) -> &dyn PasskeyStore;

    /// The user the cases act on, in the application's id format; it must
    /// exist when the store's rows reference a users table.
    fn user_id(&self) -> String {
        "user-1".to_owned()
    }

    /// A second, distinct user.
    fn other_user_id(&self) -> String {
        "user-2".to_owned()
    }

    /// The time fixture uses are recorded at; pass the store's own clock's
    /// time so they agree. Defaults to the system clock.
    fn now(&self) -> SystemTime {
        SystemClock.now()
    }
}

/// Builds the store under test for the `passkey-challenge-store` suite.
pub trait PasskeyChallengeStoreFixture: Fixture {
    /// The store under test, fresh and empty for each case.
    fn passkey_challenge_store(&self) -> &dyn PasskeyChallengeStore;

    /// The time fixture challenges are built from; pass the store's own
    /// clock's time so they agree. Defaults to the system clock.
    fn now(&self) -> SystemTime {
        SystemClock.now()
    }
}

/// Expands to one test per `passkey-store` case, in a module named
/// `passkey_store_contract`, against a fresh store from `$fixture`, a
/// [`PasskeyStoreFixture`]. A second argument, such as `tokio::test`, makes
/// each case an `async fn` under that attribute.
#[macro_export]
macro_rules! run_passkey_store_contract_tests {
    ($fixture:ty $(, $attribute:meta)?) => {
        $crate::__contract_suite!(
            passkey_store_contract,
            passkey_store,
            ($fixture $(, $attribute)?),
            [
                stores_and_returns_passkey_with_fields_intact,
                stores_post_quantum_sized_public_key_intact,
                lists_users_passkeys_oldest_first_filtered_by_rp_id,
                refuses_credential_id_already_registered,
                treats_credential_id_as_unique_across_relying_parties,
                refuses_to_record_use_of_removed_passkey,
                refuses_passkey_over_per_user_limit,
                holds_per_user_limit_under_concurrent_registration,
                adds_one_passkey_when_same_credential_races_itself,
                records_use_only_while_sign_count_still_matches,
                lets_one_of_several_concurrent_uses_with_same_counter_win,
                renames_and_removes_only_owners_passkey,
            ]
        );
    };
}

/// Expands to one test per `passkey-challenge-store` case, in a module named
/// `passkey_challenge_store_contract`, against a fresh store from
/// `$fixture`, a [`PasskeyChallengeStoreFixture`]. A second argument, such as
/// `tokio::test`, makes each case an `async fn` under that attribute.
#[macro_export]
macro_rules! run_passkey_challenge_store_contract_tests {
    ($fixture:ty $(, $attribute:meta)?) => {
        $crate::__contract_suite!(
            passkey_challenge_store_contract,
            passkey_store,
            ($fixture $(, $attribute)?),
            [
                returns_stored_challenge_once,
                returns_none_for_unknown_ceremony,
                hands_challenge_to_exactly_one_of_several_concurrent_takers,
            ]
        );
    };
}

const ML_DSA_87_COSE_KEY_BYTES: usize = 2600;
const LIMIT: u32 = 25;

fn day(days: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_767_225_600 + days * 86_400)
}

fn passkey(user_id: &str, credential_id: &str, rp_id: &str) -> Passkey {
    Passkey {
        credential_id: credential_id.to_owned(),
        user_id: user_id.to_owned(),
        rp_id: rp_id.to_owned(),
        public_key: vec![1, 2, 3, 4],
        sign_count: 0,
        transports: vec!["internal".to_owned(), "hybrid".to_owned()],
        aaguid: "00000000-0000-0000-0000-000000000000".to_owned(),
        multi_device: true,
        backed_up: true,
        name: "Laptop".to_owned(),
        created_at: day(0),
        last_used_at: None,
    }
}

const RP: &str = "login.example.com";

struct Case<'a> {
    store: &'a dyn PasskeyStore,
    user: String,
    other: String,
    now: SystemTime,
}

impl<'a> Case<'a> {
    fn new<F: PasskeyStoreFixture>(fixture: &'a F) -> Self {
        Self {
            store: fixture.passkey_store(),
            user: fixture.user_id(),
            other: fixture.other_user_id(),
            now: fixture.now(),
        }
    }

    async fn add(&self, passkey: &Passkey, limit: u32) -> PasskeyAddResult {
        self.store.add_passkey(passkey, limit).await.unwrap()
    }

    async fn find(&self, credential_id: &str) -> Option<Passkey> {
        self.store.find_passkey(credential_id).await.unwrap()
    }

    async fn ids(&self, rp_id: Option<&str>) -> Vec<String> {
        self.store
            .list_passkeys(&self.user, rp_id)
            .await
            .unwrap()
            .into_iter()
            .map(|passkey| passkey.credential_id)
            .collect()
    }

    async fn record(&self, previous: u32, next: u32, used_at: SystemTime) -> bool {
        self.store
            .record_use(
                "cred-a",
                &PasskeyUse {
                    previous_sign_count: previous,
                    sign_count: next,
                    backed_up: false,
                    used_at,
                },
            )
            .await
            .unwrap()
    }
}

fn count(results: &[PasskeyAddResult], wanted: PasskeyAddResult) -> usize {
    results.iter().filter(|&&result| result == wanted).count()
}

/// Stores and returns a passkey with its fields intact.
/// [contract:passkey-store/stores-returns-passkey-fields-intact]
pub async fn stores_and_returns_passkey_with_fields_intact<F: PasskeyStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    let stored = passkey(&case.user, "cred-a", RP);
    assert_eq!(case.add(&stored, LIMIT).await, PasskeyAddResult::Added);
    assert_eq!(case.find("cred-a").await, Some(stored));
}

/// Stores a post-quantum (ML-DSA-87) sized public key intact.
/// [contract:passkey-store/stores-post-quantum-sized-public]
pub async fn stores_post_quantum_sized_public_key_intact<F: PasskeyStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    let large = Passkey {
        public_key: (0..ML_DSA_87_COSE_KEY_BYTES)
            .map(|index| (index % 251) as u8)
            .collect(),
        ..passkey(&case.user, "cred-pq", RP)
    };
    assert_eq!(case.add(&large, LIMIT).await, PasskeyAddResult::Added);
    assert_eq!(case.find("cred-pq").await, Some(large));
}

/// Lists a user's passkeys oldest first, filtered by RP ID.
/// [contract:passkey-store/lists-users-passkeys-oldest-first]
pub async fn lists_users_passkeys_oldest_first_filtered_by_rp_id<F: PasskeyStoreFixture>(
    fixture: &F,
) {
    let case = Case::new(fixture);
    case.add(&passkey(&case.user, "cred-a", RP), LIMIT).await;
    case.add(
        &Passkey {
            created_at: day(1),
            ..passkey(&case.user, "cred-b", "other.example.com")
        },
        LIMIT,
    )
    .await;
    case.add(&passkey(&case.other, "cred-c", RP), LIMIT).await;
    assert_eq!(case.ids(None).await, ["cred-a", "cred-b"]);
    assert_eq!(case.ids(Some(RP)).await, ["cred-a"]);
}

/// Refuses a credential id that is already registered.
/// [contract:passkey-store/refuses-credential-id-already-registered]
pub async fn refuses_credential_id_already_registered<F: PasskeyStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.add(&passkey(&case.user, "cred-a", RP), LIMIT).await;
    assert_eq!(
        case.add(&passkey(&case.other, "cred-a", RP), LIMIT).await,
        PasskeyAddResult::Duplicate
    );
    assert_eq!(
        case.find("cred-a").await.map(|found| found.user_id),
        Some(case.user.clone())
    );
}

/// Treats a credential id as unique across relying parties.
/// [contract:passkey-store/treats-credential-id-unique-across]
pub async fn treats_credential_id_as_unique_across_relying_parties<F: PasskeyStoreFixture>(
    fixture: &F,
) {
    let case = Case::new(fixture);
    case.add(&passkey(&case.user, "cred-a", RP), LIMIT).await;
    assert_eq!(
        case.add(&passkey(&case.other, "cred-a", "other.example.com"), LIMIT)
            .await,
        PasskeyAddResult::Duplicate
    );
    assert_eq!(
        case.find("cred-a").await.map(|found| found.rp_id),
        Some(RP.to_owned())
    );
}

/// Refuses to record a use of a removed passkey.
/// [contract:passkey-store/refuses-record-use-removed-passkey]
pub async fn refuses_to_record_use_of_removed_passkey<F: PasskeyStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.add(&passkey(&case.user, "cred-a", RP), LIMIT).await;
    case.store
        .remove_passkey(&case.user, "cred-a")
        .await
        .unwrap();
    assert!(!case.record(0, 1, case.now).await);
}

/// Refuses a passkey over the per-user limit.
/// [contract:passkey-store/refuses-passkey-over-per-user]
pub async fn refuses_passkey_over_per_user_limit<F: PasskeyStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.add(&passkey(&case.user, "cred-a", RP), 2).await;
    case.add(&passkey(&case.user, "cred-b", RP), 2).await;
    assert_eq!(
        case.add(&passkey(&case.user, "cred-c", RP), 2).await,
        PasskeyAddResult::LimitReached
    );
    assert_eq!(
        case.add(&passkey(&case.other, "cred-d", RP), 2).await,
        PasskeyAddResult::Added
    );
}

/// Holds the per-user limit under concurrent registration.
/// [contract:passkey-store/holds-per-user-limit-under]
pub async fn holds_per_user_limit_under_concurrent_registration<F: PasskeyStoreFixture>(
    fixture: &F,
) {
    let case = Case::new(fixture);
    let passkeys: Vec<Passkey> = (0..CONCURRENT_CALLERS)
        .map(|caller| passkey(&case.user, &format!("cred-{caller}"), RP))
        .collect();
    let (passkeys, racing) = (&passkeys, &case);
    let results = race(|caller| async move {
        match passkeys.get(caller) {
            Some(passkey) => racing.add(passkey, 3).await,
            None => PasskeyAddResult::Duplicate,
        }
    })
    .await;
    assert_eq!(count(&results, PasskeyAddResult::Added), 3);
    assert_eq!(case.ids(None).await.len(), 3);
}

/// Adds one passkey when the same credential races itself.
/// [contract:passkey-store/adds-passkey-same-credential-races]
pub async fn adds_one_passkey_when_same_credential_races_itself<F: PasskeyStoreFixture>(
    fixture: &F,
) {
    let case = Case::new(fixture);
    let stored = passkey(&case.user, "cred-a", RP);
    let results = race(|_| case.add(&stored, LIMIT)).await;
    assert_eq!(count(&results, PasskeyAddResult::Added), 1);
    assert_eq!(
        count(&results, PasskeyAddResult::Duplicate),
        CONCURRENT_CALLERS - 1
    );
}

/// Records a use only while the sign count still matches.
/// [contract:passkey-store/records-use-only-sign-count]
pub async fn records_use_only_while_sign_count_still_matches<F: PasskeyStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.add(&passkey(&case.user, "cred-a", RP), LIMIT).await;
    let used_at = day(31);
    assert!(case.record(0, 5, used_at).await);
    let stored = case.find("cred-a").await.unwrap();
    assert_eq!(stored.sign_count, 5);
    assert!(!stored.backed_up);
    assert_eq!(stored.last_used_at, Some(used_at));
    assert!(!case.record(0, 6, used_at).await);
    assert_eq!(case.find("cred-a").await.unwrap().sign_count, 5);
}

/// Lets one of several concurrent uses with the same counter win.
/// [contract:passkey-store/lets-several-concurrent-uses-same]
pub async fn lets_one_of_several_concurrent_uses_with_same_counter_win<F: PasskeyStoreFixture>(
    fixture: &F,
) {
    let case = Case::new(fixture);
    case.add(&passkey(&case.user, "cred-a", RP), LIMIT).await;
    let results = race(|caller| case.record(0, caller as u32 + 1, case.now)).await;
    assert_eq!(results.iter().filter(|&&won| won).count(), 1);
}

/// Renames and removes only the owner's passkey.
/// [contract:passkey-store/renames-removes-only-owners-passkey]
pub async fn renames_and_removes_only_owners_passkey<F: PasskeyStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    let store = case.store;
    case.add(&passkey(&case.user, "cred-a", RP), LIMIT).await;
    assert!(
        !store
            .rename_passkey(&case.other, "cred-a", "Mine")
            .await
            .unwrap()
    );
    assert!(!store.remove_passkey(&case.other, "cred-a").await.unwrap());
    assert!(
        store
            .rename_passkey(&case.user, "cred-a", "Phone")
            .await
            .unwrap()
    );
    assert_eq!(
        case.find("cred-a").await.map(|found| found.name),
        Some("Phone".to_owned())
    );
    assert!(store.remove_passkey(&case.user, "cred-a").await.unwrap());
    assert_eq!(case.find("cred-a").await, None);
    assert!(!store.remove_passkey(&case.user, "cred-a").await.unwrap());
}

fn challenge(now: SystemTime) -> PasskeyChallenge {
    PasskeyChallenge {
        challenge: "c2lnbi1tZQ".to_owned(),
        ceremony: PasskeyCeremonyKind::Authentication,
        rp_id: RP.to_owned(),
        user_id: Some("user-1".to_owned()),
        expires_at: now + Duration::from_secs(60),
    }
}

/// Returns a stored challenge once.
/// [contract:passkey-challenge-store/returns-stored-challenge-once]
pub async fn returns_stored_challenge_once<F: PasskeyChallengeStoreFixture>(fixture: &F) {
    let store = fixture.passkey_challenge_store();
    let stored = challenge(fixture.now());
    store.put("ceremony-1", &stored).await.unwrap();
    assert_eq!(store.take("ceremony-1").await.unwrap(), Some(stored));
    assert_eq!(store.take("ceremony-1").await.unwrap(), None);
}

/// Answers `None` for an unknown ceremony.
/// [contract:passkey-challenge-store/returns-undefined-unknown-ceremony]
pub async fn returns_none_for_unknown_ceremony<F: PasskeyChallengeStoreFixture>(fixture: &F) {
    let store = fixture.passkey_challenge_store();
    assert_eq!(store.take("missing").await.unwrap(), None);
}

/// Hands a challenge to exactly one of several concurrent takers.
/// [contract:passkey-challenge-store/hands-challenge-exactly-several-concurrent]
pub async fn hands_challenge_to_exactly_one_of_several_concurrent_takers<
    F: PasskeyChallengeStoreFixture,
>(
    fixture: &F,
) {
    let store = fixture.passkey_challenge_store();
    store
        .put("ceremony-1", &challenge(fixture.now()))
        .await
        .unwrap();
    let results = race(|_| async { store.take("ceremony-1").await.unwrap() }).await;
    assert_eq!(results.iter().filter(|taken| taken.is_some()).count(), 1);
}
