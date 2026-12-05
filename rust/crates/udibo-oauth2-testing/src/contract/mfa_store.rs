//! The `mfa-store` suite (`conformance/contracts/mfa-store.yaml`): an
//! [`MfaStore`] promotes only the secret still pending, advances the replay
//! guard only forward, and burns each recovery hash once, under concurrent
//! calls as well as sequential ones.
//!
//! The race cases issue overlapping calls and assert what a conditional write
//! produces; a store that reads, awaits, then writes fails them in practice.
//! A race is probabilistic, so a lucky interleaving can still pass one run.

use udibo_oauth2_identity::mfa::{MfaStore, MfaTotpRecord};

use super::{CONCURRENT_CALLERS, Fixture, race};

/// Builds the store under test for the `mfa-store` suite.
pub trait MfaStoreFixture: Fixture {
    /// The store under test, fresh and empty for each case: a recovery hash
    /// left behind by one case makes the single-use checks meaningless.
    fn mfa_store(&self) -> &dyn MfaStore;

    /// The user the cases act on, in the application's id format; a store
    /// whose rows reference a users table needs it to exist.
    fn user_id(&self) -> String {
        "user-1".to_owned()
    }

    /// A second user, distinct from [`user_id`](Self::user_id), whose
    /// records must stay apart from the first.
    fn other_user_id(&self) -> String {
        "user-2".to_owned()
    }
}

/// Expands to one test per `mfa-store` case, in a module named
/// `mfa_store_contract`, against a fresh store from `$fixture`, an
/// [`MfaStoreFixture`]. A second argument, such as `tokio::test`, makes each
/// case an `async fn` under that attribute.
#[macro_export]
macro_rules! run_mfa_store_contract_tests {
    ($fixture:ty $(, $attribute:meta)?) => {
        $crate::__contract_suite!(
            mfa_store_contract,
            mfa_store,
            ($fixture $(, $attribute)?),
            [
                get_totp_returns_none_for_user_with_no_record,
                set_pending_totp_stores_pending_secret_without_activating_it,
                set_pending_totp_replaces_previous_pending_secret,
                set_pending_totp_keeps_active_credential_when_new_enrollment_starts,
                set_pending_totp_keeps_each_users_record_separate,
                activate_totp_promotes_matching_pending_secret_and_clears_it,
                activate_totp_refuses_when_user_has_no_pending_secret,
                activate_totp_refuses_secret_newer_enrollment_replaced,
                activate_totp_activates_for_exactly_one_of_concurrent_confirmations,
                activate_totp_activates_for_exactly_one_of_two_concurrent_enrollments,
                clear_totp_removes_active_credential_and_pending_secret,
                clear_totp_is_no_op_for_user_with_no_record,
                advance_last_step_advances_to_higher_step,
                advance_last_step_refuses_step_already_spent,
                advance_last_step_refuses_earlier_step,
                advance_last_step_refuses_for_user_with_no_record,
                advance_last_step_admits_exactly_one_of_concurrent_claims,
                advance_last_step_never_regresses_under_concurrent_claims,
                recovery_hashes_without_credential_reads_none_and_redeems_none,
                recovery_hashes_returns_empty_list_for_user_with_none,
                recovery_hashes_replaces_stored_set_exactly,
                recovery_hashes_clears_set_given_empty_list,
                recovery_hashes_keeps_each_users_codes_separate,
                recovery_hashes_burns_consumed_hash_and_refuses_it_afterwards,
                recovery_hashes_refuses_hash_never_stored,
                recovery_hashes_burns_code_for_exactly_one_of_concurrent_redemptions,
                recovery_hashes_burns_both_codes_redeemed_concurrently,
            ]
        );
    };
}

const SECRET_A: &str = "AAAAAAAAAAAAAAAA";
const SECRET_B: &str = "BBBBBBBBBBBBBBBB";

struct Case<'a> {
    store: &'a dyn MfaStore,
    user: String,
    other: String,
}

impl<'a> Case<'a> {
    fn new<F: MfaStoreFixture>(fixture: &'a F) -> Self {
        Self {
            store: fixture.mfa_store(),
            user: fixture.user_id(),
            other: fixture.other_user_id(),
        }
    }

    async fn get(&self, user: &str) -> Option<MfaTotpRecord> {
        self.store.get_totp(user).await.unwrap()
    }

    async fn record(&self) -> MfaTotpRecord {
        self.get(&self.user)
            .await
            .unwrap_or_else(|| panic!("expected a TOTP record"))
    }

    async fn pending(&self, user: &str, secret: &str) {
        self.store.set_pending_totp(user, secret).await.unwrap();
    }

    async fn activate(&self, user: &str, secret: &str, step: u64) -> bool {
        self.store.activate_totp(user, secret, step).await.unwrap()
    }

    async fn enrolled(&self, user: &str, step: u64) {
        self.pending(user, SECRET_A).await;
        assert!(self.activate(user, SECRET_A, step).await);
    }

    async fn advance(&self, user: &str, step: u64) -> bool {
        self.store.advance_last_step(user, step).await.unwrap()
    }

    async fn hashes(&self, user: &str) -> Vec<String> {
        self.store.get_recovery_hashes(user).await.unwrap()
    }

    async fn set_hashes(&self, hashes: &[&str]) {
        let hashes: Vec<String> = hashes.iter().map(|&hash| hash.to_owned()).collect();
        self.store
            .set_recovery_hashes(&self.user, &hashes)
            .await
            .unwrap();
    }

    async fn consume(&self, user: &str, hash: &str) -> bool {
        self.store.consume_recovery_hash(user, hash).await.unwrap()
    }

    async fn both_enrolled(&self) {
        self.enrolled(&self.user, 1).await;
        self.enrolled(&self.other, 1).await;
    }
}

fn secret(record: &MfaTotpRecord) -> Option<&str> {
    record
        .secret_base32
        .as_ref()
        .map(|secret| secret.expose_secret())
}

fn pending_secret(record: &MfaTotpRecord) -> Option<&str> {
    record
        .pending_secret_base32
        .as_ref()
        .map(|secret| secret.expose_secret())
}

fn count_true(results: &[bool]) -> usize {
    results.iter().filter(|&&result| result).count()
}

/// Answers `None` for a user with no record.
/// [contract:mfa-store/gettotp-setpendingtotp/returns-undefined-user-no-record]
pub async fn get_totp_returns_none_for_user_with_no_record<F: MfaStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    assert_eq!(case.get(&case.user).await, None);
}

/// Stores a pending secret without activating it.
/// [contract:mfa-store/gettotp-setpendingtotp/stores-pending-secret-without-activating]
pub async fn set_pending_totp_stores_pending_secret_without_activating_it<F: MfaStoreFixture>(
    fixture: &F,
) {
    let case = Case::new(fixture);
    case.pending(&case.user, SECRET_A).await;
    let record = case.record().await;
    assert_eq!(pending_secret(&record), Some(SECRET_A));
    assert_eq!(secret(&record), None);
}

/// Replaces a previous pending secret.
/// [contract:mfa-store/gettotp-setpendingtotp/replaces-previous-pending-secret]
pub async fn set_pending_totp_replaces_previous_pending_secret<F: MfaStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.pending(&case.user, SECRET_A).await;
    case.pending(&case.user, SECRET_B).await;
    assert_eq!(pending_secret(&case.record().await), Some(SECRET_B));
}

/// Keeps an active credential when a new enrollment starts.
/// [contract:mfa-store/gettotp-setpendingtotp/keeps-active-credential-new-enrollment]
pub async fn set_pending_totp_keeps_active_credential_when_new_enrollment_starts<
    F: MfaStoreFixture,
>(
    fixture: &F,
) {
    let case = Case::new(fixture);
    case.enrolled(&case.user, 100).await;
    case.pending(&case.user, SECRET_B).await;
    let record = case.record().await;
    assert_eq!(secret(&record), Some(SECRET_A));
    assert_eq!(record.last_step, Some(100));
    assert_eq!(pending_secret(&record), Some(SECRET_B));
}

/// Keeps each user's record separate.
/// [contract:mfa-store/gettotp-setpendingtotp/keeps-each-users-record-separate]
pub async fn set_pending_totp_keeps_each_users_record_separate<F: MfaStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.pending(&case.user, SECRET_A).await;
    assert_eq!(case.get(&case.other).await, None);
}

/// Promotes the matching pending secret and clears it.
/// [contract:mfa-store/activatetotp/promotes-matching-pending-secret-clears]
pub async fn activate_totp_promotes_matching_pending_secret_and_clears_it<F: MfaStoreFixture>(
    fixture: &F,
) {
    let case = Case::new(fixture);
    case.pending(&case.user, SECRET_A).await;
    assert!(case.activate(&case.user, SECRET_A, 42).await);
    let record = case.record().await;
    assert_eq!(secret(&record), Some(SECRET_A));
    assert_eq!(record.last_step, Some(42));
    assert_eq!(pending_secret(&record), None);
}

/// Refuses when the user has no pending secret.
/// [contract:mfa-store/activatetotp/refuses-user-has-no-pending]
pub async fn activate_totp_refuses_when_user_has_no_pending_secret<F: MfaStoreFixture>(
    fixture: &F,
) {
    let case = Case::new(fixture);
    assert!(!case.activate(&case.user, SECRET_A, 42).await);
    assert_eq!(case.get(&case.user).await, None);
}

/// Refuses a secret a newer enrollment replaced, changing nothing.
/// [contract:mfa-store/activatetotp/refuses-secret-newer-enrollment-replaced]
pub async fn activate_totp_refuses_secret_newer_enrollment_replaced<F: MfaStoreFixture>(
    fixture: &F,
) {
    let case = Case::new(fixture);
    case.pending(&case.user, SECRET_A).await;
    case.pending(&case.user, SECRET_B).await;
    assert!(!case.activate(&case.user, SECRET_A, 42).await);
    let record = case.record().await;
    assert_eq!(secret(&record), None);
    assert_eq!(pending_secret(&record), Some(SECRET_B));
}

/// Activates for exactly one of [`CONCURRENT_CALLERS`] concurrent
/// confirmations.
/// [contract:mfa-store/activatetotp/activates-exactly-n-concurrent-confirmations]
pub async fn activate_totp_activates_for_exactly_one_of_concurrent_confirmations<
    F: MfaStoreFixture,
>(
    fixture: &F,
) {
    let case = Case::new(fixture);
    case.pending(&case.user, SECRET_A).await;
    let results = race(|caller| case.activate(&case.user, SECRET_A, 10 + caller as u64)).await;
    assert_eq!(
        count_true(&results),
        1,
        "the pending secret must be claimable once: a second concurrent confirmation finds it \
         already spent ({CONCURRENT_CALLERS} callers)"
    );
    let record = case.record().await;
    assert_eq!(secret(&record), Some(SECRET_A));
    assert_eq!(pending_secret(&record), None);
}

/// Activates for exactly one of two concurrent enrollments.
/// [contract:mfa-store/activatetotp/activates-exactly-two-concurrent-enrollments]
pub async fn activate_totp_activates_for_exactly_one_of_two_concurrent_enrollments<
    F: MfaStoreFixture,
>(
    fixture: &F,
) {
    let case = Case::new(fixture);
    case.pending(&case.user, SECRET_B).await;
    let (first, second) = futures_util::future::join(
        case.activate(&case.user, SECRET_A, 10),
        case.activate(&case.user, SECRET_B, 20),
    )
    .await;
    assert_eq!(count_true(&[first, second]), 1);
    assert_eq!(
        secret(&case.record().await),
        Some(SECRET_B),
        "only the secret that was actually pending may become active"
    );
}

/// Removes the active credential and any pending secret.
/// [contract:mfa-store/cleartotp/removes-active-credential-any-pending]
pub async fn clear_totp_removes_active_credential_and_pending_secret<F: MfaStoreFixture>(
    fixture: &F,
) {
    let case = Case::new(fixture);
    case.enrolled(&case.user, 5).await;
    case.pending(&case.user, SECRET_B).await;
    case.store.clear_totp(&case.user).await.unwrap();
    assert_eq!(case.get(&case.user).await, None);
}

/// Is a no-op for a user with no record.
/// [contract:mfa-store/cleartotp/no-op-user-no-record]
pub async fn clear_totp_is_no_op_for_user_with_no_record<F: MfaStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.store.clear_totp(&case.user).await.unwrap();
    assert_eq!(case.get(&case.user).await, None);
}

/// Advances to a higher step.
/// [contract:mfa-store/advancelaststep/advances-higher-step]
pub async fn advance_last_step_advances_to_higher_step<F: MfaStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.enrolled(&case.user, 100).await;
    assert!(case.advance(&case.user, 101).await);
    assert_eq!(case.record().await.last_step, Some(101));
}

/// Refuses the step already spent.
/// [contract:mfa-store/advancelaststep/refuses-step-already-spent]
pub async fn advance_last_step_refuses_step_already_spent<F: MfaStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.enrolled(&case.user, 100).await;
    assert!(!case.advance(&case.user, 100).await);
    assert_eq!(case.record().await.last_step, Some(100));
}

/// Refuses an earlier step, leaving the guard where it was.
/// [contract:mfa-store/advancelaststep/refuses-earlier-step-leaving-guard]
pub async fn advance_last_step_refuses_earlier_step<F: MfaStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.enrolled(&case.user, 100).await;
    assert!(!case.advance(&case.user, 99).await);
    assert_eq!(case.record().await.last_step, Some(100));
}

/// Refuses for a user with no record.
/// [contract:mfa-store/advancelaststep/refuses-user-no-record]
pub async fn advance_last_step_refuses_for_user_with_no_record<F: MfaStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.enrolled(&case.user, 100).await;
    assert!(!case.advance(&case.other, 1).await);
}

/// Admits exactly one of [`CONCURRENT_CALLERS`] concurrent claims on the same
/// step.
/// [contract:mfa-store/advancelaststep/admits-exactly-n-concurrent-claims]
pub async fn advance_last_step_admits_exactly_one_of_concurrent_claims<F: MfaStoreFixture>(
    fixture: &F,
) {
    let case = Case::new(fixture);
    case.enrolled(&case.user, 100).await;
    let results = race(|_| case.advance(&case.user, 101)).await;
    assert_eq!(
        count_true(&results),
        1,
        "a time step is spendable once: the loser must read as a replay"
    );
    assert_eq!(case.record().await.last_step, Some(101));
}

/// Never regresses under concurrent claims on different steps.
/// [contract:mfa-store/advancelaststep/never-regresses-under-concurrent-claims]
pub async fn advance_last_step_never_regresses_under_concurrent_claims<F: MfaStoreFixture>(
    fixture: &F,
) {
    let case = Case::new(fixture);
    case.enrolled(&case.user, 100).await;
    futures_util::future::join(case.advance(&case.user, 105), case.advance(&case.user, 101)).await;
    assert_eq!(
        case.record().await.last_step,
        Some(105),
        "the highest accepted step must survive a concurrent lower one"
    );
}

/// For a user without a credential: reads none and redeems none.
/// [contract:mfa-store/recovery-hashes-user/reads-none-redeems-none]
pub async fn recovery_hashes_without_credential_reads_none_and_redeems_none<F: MfaStoreFixture>(
    fixture: &F,
) {
    let case = Case::new(fixture);
    assert_eq!(case.hashes(&case.other).await, Vec::<String>::new());
    assert!(!case.consume(&case.other, "h1").await);
}

/// Answers an empty list for a user with none.
/// [contract:mfa-store/recovery-hashes/returns-empty-list-user-none]
pub async fn recovery_hashes_returns_empty_list_for_user_with_none<F: MfaStoreFixture>(
    fixture: &F,
) {
    let case = Case::new(fixture);
    case.both_enrolled().await;
    assert_eq!(case.hashes(&case.user).await, Vec::<String>::new());
}

/// Replaces the stored set exactly.
/// [contract:mfa-store/recovery-hashes/replaces-stored-set-exactly]
pub async fn recovery_hashes_replaces_stored_set_exactly<F: MfaStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.both_enrolled().await;
    case.set_hashes(&["h1", "h2", "h3"]).await;
    let mut stored = case.hashes(&case.user).await;
    stored.sort();
    assert_eq!(stored, ["h1", "h2", "h3"]);
    case.set_hashes(&["h4"]).await;
    assert_eq!(case.hashes(&case.user).await, ["h4"]);
}

/// Clears the set when given an empty list.
/// [contract:mfa-store/recovery-hashes/clears-set-given-empty-list]
pub async fn recovery_hashes_clears_set_given_empty_list<F: MfaStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.both_enrolled().await;
    case.set_hashes(&["h1"]).await;
    case.set_hashes(&[]).await;
    assert_eq!(case.hashes(&case.user).await, Vec::<String>::new());
}

/// Keeps each user's codes separate.
/// [contract:mfa-store/recovery-hashes/keeps-each-users-codes-separate]
pub async fn recovery_hashes_keeps_each_users_codes_separate<F: MfaStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.both_enrolled().await;
    case.set_hashes(&["h1"]).await;
    assert_eq!(case.hashes(&case.other).await, Vec::<String>::new());
    assert!(!case.consume(&case.other, "h1").await);
    assert_eq!(case.hashes(&case.user).await, ["h1"]);
}

/// Burns a consumed hash and refuses it afterwards.
/// [contract:mfa-store/recovery-hashes/burns-consumed-hash-refuses-afterwards]
pub async fn recovery_hashes_burns_consumed_hash_and_refuses_it_afterwards<F: MfaStoreFixture>(
    fixture: &F,
) {
    let case = Case::new(fixture);
    case.both_enrolled().await;
    case.set_hashes(&["h1", "h2"]).await;
    assert!(case.consume(&case.user, "h1").await);
    assert!(!case.consume(&case.user, "h1").await);
    assert_eq!(case.hashes(&case.user).await, ["h2"]);
}

/// Refuses a hash that was never stored.
/// [contract:mfa-store/recovery-hashes/refuses-hash-was-never-stored]
pub async fn recovery_hashes_refuses_hash_never_stored<F: MfaStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.both_enrolled().await;
    case.set_hashes(&["h1"]).await;
    assert!(!case.consume(&case.user, "nope").await);
    assert_eq!(case.hashes(&case.user).await, ["h1"]);
}

/// Burns a code for exactly one of [`CONCURRENT_CALLERS`] concurrent
/// redemptions.
/// [contract:mfa-store/recovery-hashes/burns-code-exactly-n-concurrent]
pub async fn recovery_hashes_burns_code_for_exactly_one_of_concurrent_redemptions<
    F: MfaStoreFixture,
>(
    fixture: &F,
) {
    let case = Case::new(fixture);
    case.both_enrolled().await;
    case.set_hashes(&["h1", "h2"]).await;
    let results = race(|_| case.consume(&case.user, "h1")).await;
    assert_eq!(
        count_true(&results),
        1,
        "a recovery code is single-use: requests racing one code must not each be told they \
         redeemed it"
    );
    assert_eq!(case.hashes(&case.user).await, ["h2"]);
}

/// Burns both codes when two different ones are redeemed concurrently.
/// [contract:mfa-store/recovery-hashes/burns-both-codes-two-different]
pub async fn recovery_hashes_burns_both_codes_redeemed_concurrently<F: MfaStoreFixture>(
    fixture: &F,
) {
    let case = Case::new(fixture);
    case.both_enrolled().await;
    case.set_hashes(&["h1", "h2", "h3"]).await;
    let (first, second) = futures_util::future::join(
        case.consume(&case.user, "h1"),
        case.consume(&case.user, "h2"),
    )
    .await;
    assert_eq!(count_true(&[first, second]), 2);
    assert_eq!(
        case.hashes(&case.user).await,
        ["h3"],
        "neither deletion may be lost to the other's stale read"
    );
}
