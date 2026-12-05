//! The `lockout-store` suite (`conformance/contracts/lockout-store.yaml`): a
//! [`LockoutStore`] hands every attempt its own count, locks only while the
//! count it was given still stands, and never moves a lock already in force.
//!
//! `now` is passed on every call, so the lock-expiry cases need no timer.

use std::time::{Duration, SystemTime};

use udibo_oauth2::clock::{Clock, SystemClock};
use udibo_oauth2_identity::lockout::{LockoutRecord, LockoutStore};

use super::Fixture;

/// Builds the store under test for the `lockout-store` suite.
pub trait LockoutStoreFixture: Fixture {
    /// The store under test.
    fn lockout_store(&self) -> &dyn LockoutStore;

    /// The account the cases act on, in the application's id format; a store
    /// that keeps the count on the user's own row needs it to exist.
    fn user_id(&self) -> String {
        "user-1".to_owned()
    }

    /// A second account, distinct from [`user_id`](Self::user_id).
    fn other_user_id(&self) -> String {
        "user-2".to_owned()
    }

    /// The time the cases pass as `now`. Defaults to the system clock.
    fn now(&self) -> SystemTime {
        SystemClock.now()
    }
}

/// Expands to one test per `lockout-store` case, in a module named
/// `lockout_store_contract`, against a fresh store from `$fixture`, a
/// [`LockoutStoreFixture`]. A second argument, such as `tokio::test`, makes
/// each case an `async fn` under that attribute.
#[macro_export]
macro_rules! run_lockout_store_contract_tests {
    ($fixture:ty $(, $attribute:meta)?) => {
        $crate::__contract_suite!(
            lockout_store_contract,
            lockout_store,
            ($fixture $(, $attribute)?),
            [
                get_returns_none_for_account_with_no_record,
                increment_records_first_failure_as_one,
                increment_adds_one_failure_per_call,
                increment_counts_each_account_on_its_own,
                increment_keeps_active_lock_while_counting,
                increment_starts_fresh_count_once_lock_expired,
                increment_gives_every_concurrent_failure_its_own_count,
                increment_gives_every_concurrent_attempt_against_lock_its_own_count,
                set_persists_record_as_given,
                set_replaces_existing_record,
                lock_locks_account_while_count_stands,
                lock_locks_when_later_attempts_counted_past,
                lock_leaves_active_locks_end_alone,
                lock_gives_concurrent_locks_one_end,
                lock_replaces_expired_lock,
                lock_refuses_once_account_cleared,
                lock_refuses_once_fresh_count_started_below,
                lock_locks_only_account_given,
                release_takes_back_one_counted_attempt,
                release_leaves_no_count_behind_for_last_attempt,
                release_never_takes_count_below_zero,
                release_drops_lock_once_count_falls_below_max,
                release_keeps_lock_while_count_still_reaches_max,
                release_takes_back_exactly_one_attempt_among_concurrent_attempts,
                release_takes_back_one_attempt_per_concurrent_release,
                release_leaves_record_whose_lock_expired,
                release_releases_only_account_given,
                clear_drops_accounts_failures_and_lock,
                clear_clears_only_account_given,
                clear_is_no_op_for_account_with_no_record,
            ]
        );
    };
}

const MINUTE: Duration = Duration::from_secs(60);
const MS: Duration = Duration::from_millis(1);
const MAX_ATTEMPTS: u32 = 3;

struct Case<'a> {
    store: &'a dyn LockoutStore,
    user: String,
    other: String,
    now: SystemTime,
}

impl<'a> Case<'a> {
    fn new<F: LockoutStoreFixture>(fixture: &'a F) -> Self {
        Self {
            store: fixture.lockout_store(),
            user: fixture.user_id(),
            other: fixture.other_user_id(),
            now: fixture.now(),
        }
    }

    async fn get(&self, user: &str, now: SystemTime) -> Option<LockoutRecord> {
        self.store.get(user, now).await.unwrap()
    }

    async fn failures(&self, user: &str) -> u32 {
        self.get(user, self.now)
            .await
            .map_or(0, |record| record.failures)
    }

    async fn increment(&self, user: &str) -> LockoutRecord {
        self.store.increment(user, self.now).await.unwrap()
    }

    async fn increments(&self, times: usize) {
        for _ in 0..times {
            self.increment(&self.user).await;
        }
    }

    async fn set(&self, failures: u32, locked_until: Option<SystemTime>) {
        self.store
            .set(&self.user, LockoutRecord::new(failures, locked_until))
            .await
            .unwrap();
    }

    async fn lock(&self, failures: u32, until: SystemTime, now: SystemTime) -> Option<SystemTime> {
        self.store
            .lock(&self.user, failures, until, now)
            .await
            .unwrap()
    }

    async fn release(&self, max_attempts: u32) {
        self.store
            .release(&self.user, max_attempts, self.now)
            .await
            .unwrap();
    }
}

/// Answers `None` for an account with no record.
/// [contract:lockout-store/get/returns-undefined-account-no-record]
pub async fn get_returns_none_for_account_with_no_record<F: LockoutStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    assert_eq!(case.get(&case.user, case.now).await, None);
}

/// Records the first failure as one.
/// [contract:lockout-store/increment/records-first-failure]
pub async fn increment_records_first_failure_as_one<F: LockoutStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    let result = case.increment(&case.user).await;
    assert_eq!(result.failures, 1);
    assert_eq!(result.locked_until, None);
    assert_eq!(case.failures(&case.user).await, 1);
}

/// Adds one failure per call.
/// [contract:lockout-store/increment/adds-failure-per-call]
pub async fn increment_adds_one_failure_per_call<F: LockoutStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.increments(2).await;
    assert_eq!(case.increment(&case.user).await.failures, 3);
}

/// Counts each account on its own.
/// [contract:lockout-store/increment/counts-each-account-own]
pub async fn increment_counts_each_account_on_its_own<F: LockoutStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.increments(2).await;
    assert_eq!(case.increment(&case.other).await.failures, 1);
}

/// Keeps an active lock while counting the failure.
/// [contract:lockout-store/increment/keeps-active-lock-counting-failure]
pub async fn increment_keeps_active_lock_while_counting<F: LockoutStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    let until = case.now + MINUTE;
    case.set(10, Some(until)).await;
    let result = case.increment(&case.user).await;
    assert_eq!(result.failures, 11);
    assert_eq!(
        result.locked_until,
        Some(until),
        "a failed attempt against a locked account must not extend or drop \
         the lock the store is holding"
    );
}

/// Starts a fresh count once the lock has expired.
/// [contract:lockout-store/increment/starts-fresh-count-once-lock]
pub async fn increment_starts_fresh_count_once_lock_expired<F: LockoutStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.set(10, Some(case.now - MS)).await;
    let result = case.increment(&case.user).await;
    assert_eq!(result.failures, 1);
    assert_eq!(
        result.locked_until, None,
        "an expired lock must be dropped, not carried into the next window"
    );
}

/// Gives every concurrent failure its own count.
/// [contract:lockout-store/increment/gives-every-concurrent-failure-own]
pub async fn increment_gives_every_concurrent_failure_its_own_count<F: LockoutStoreFixture>(
    fixture: &F,
) {
    let case = Case::new(fixture);
    let mut counts: Vec<u32> =
        futures_util::future::join_all((0..5).map(|_| case.increment(&case.user)))
            .await
            .into_iter()
            .map(|record| record.failures)
            .collect();
    counts.sort_unstable();
    assert_eq!(
        counts,
        [1, 2, 3, 4, 5],
        "sign-in is admitted on the returned count: concurrent attempts \
         sharing a count each get another guess past the threshold"
    );
    assert_eq!(case.failures(&case.user).await, 5);
}

/// Gives every concurrent attempt against an active lock its own count, and
/// shows each of them the lock.
/// [contract:lockout-store/increment/gives-every-concurrent-attempt-against]
pub async fn increment_gives_every_concurrent_attempt_against_lock_its_own_count<
    F: LockoutStoreFixture,
>(
    fixture: &F,
) {
    let case = Case::new(fixture);
    let until = case.now + MINUTE;
    case.set(3, Some(until)).await;
    let results: Vec<LockoutRecord> =
        futures_util::future::join_all((0..4).map(|_| case.increment(&case.user))).await;
    let mut counts: Vec<u32> = results.iter().map(|record| record.failures).collect();
    counts.sort_unstable();
    assert_eq!(counts, [4, 5, 6, 7]);
    assert!(
        results
            .iter()
            .all(|record| record.locked_until == Some(until)),
        "every attempt counted during the lock must see it, or one is \
         admitted to the password check"
    );
}

/// Persists the record as given.
/// [contract:lockout-store/set/persists-record-given]
pub async fn set_persists_record_as_given<F: LockoutStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    let until = case.now + MINUTE;
    case.set(10, Some(until)).await;
    assert_eq!(
        case.get(&case.user, case.now).await,
        Some(LockoutRecord::new(10, Some(until)))
    );
}

/// Replaces a record that was already there.
/// [contract:lockout-store/set/replaces-record-was-already-there]
pub async fn set_replaces_existing_record<F: LockoutStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.increment(&case.user).await;
    case.set(4, None).await;
    assert_eq!(
        case.get(&case.user, case.now).await,
        Some(LockoutRecord::new(4, None))
    );
}

/// Locks the account while its count stands, keeping the count.
/// [contract:lockout-store/lock/locks-account-count-stands-keeping]
pub async fn lock_locks_account_while_count_stands<F: LockoutStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.increments(3).await;
    let until = case.now + MINUTE;
    assert_eq!(case.lock(3, until, case.now).await, Some(until));
    assert_eq!(
        case.get(&case.user, case.now).await,
        Some(LockoutRecord::new(3, Some(until)))
    );
}

/// Locks when later attempts were counted past the lock's own count.
/// [contract:lockout-store/lock/locks-later-attempts-counted-past]
pub async fn lock_locks_when_later_attempts_counted_past<F: LockoutStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.increments(5).await;
    let until = case.now + MINUTE;
    assert_eq!(case.lock(3, until, case.now).await, Some(until));
    assert_eq!(case.failures(&case.user).await, 5);
}

/// Leaves an active lock's end alone and reports it.
/// [contract:lockout-store/lock/leaves-active-locks-end-alone]
pub async fn lock_leaves_active_locks_end_alone<F: LockoutStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.increments(4).await;
    let until = case.now + MINUTE;
    case.lock(3, until, case.now).await;
    assert_eq!(
        case.lock(4, until + MS, case.now + MS).await,
        Some(until),
        "a later over-budget attempt must learn the end already in force, \
         not move it past the one the lockout event reported"
    );
    assert_eq!(
        case.get(&case.user, case.now + MS)
            .await
            .and_then(|record| record.locked_until),
        Some(until)
    );
}

/// Gives concurrent locks one end.
/// [contract:lockout-store/lock/gives-concurrent-locks-end]
pub async fn lock_gives_concurrent_locks_one_end<F: LockoutStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.increments(6).await;
    let ends = futures_util::future::join_all((0..4u32).map(|offset| {
        let shift = MS * offset;
        case.lock(3 + offset, case.now + MINUTE + shift, case.now + shift)
    }))
    .await;
    let stored = case
        .get(&case.user, case.now + MS * 3)
        .await
        .and_then(|record| record.locked_until);
    assert!(stored.is_some(), "one of the locks must land");
    assert!(
        ends.iter().all(|end| *end == stored),
        "a read then a write lets one lock overwrite another's end"
    );
}

/// Replaces a lock that has expired.
/// [contract:lockout-store/lock/replaces-lock-has-expired]
pub async fn lock_replaces_expired_lock<F: LockoutStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.set(3, Some(case.now - MS)).await;
    let until = case.now + MINUTE;
    assert_eq!(case.lock(3, until, case.now).await, Some(until));
    assert_eq!(
        case.get(&case.user, case.now)
            .await
            .and_then(|record| record.locked_until),
        Some(until)
    );
}

/// Refuses once the account was cleared.
/// [contract:lockout-store/lock/refuses-once-account-was-cleared]
pub async fn lock_refuses_once_account_cleared<F: LockoutStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.increments(3).await;
    case.store.clear(&case.user).await.unwrap();
    assert_eq!(
        case.lock(3, case.now + MINUTE, case.now).await,
        None,
        "a lock computed before a successful sign-in must not land after it"
    );
    assert_eq!(case.get(&case.user, case.now).await, None);
}

/// Refuses once a fresh count started below the lock's count.
/// [contract:lockout-store/lock/refuses-once-fresh-count-started]
pub async fn lock_refuses_once_fresh_count_started_below<F: LockoutStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.increments(3).await;
    case.store.clear(&case.user).await.unwrap();
    case.increment(&case.user).await;
    assert_eq!(case.lock(3, case.now + MINUTE, case.now).await, None);
    assert_eq!(
        case.get(&case.user, case.now).await,
        Some(LockoutRecord::new(1, None))
    );
}

/// Locks only the account it is given.
/// [contract:lockout-store/lock/locks-only-account-given]
pub async fn lock_locks_only_account_given<F: LockoutStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.increments(3).await;
    case.increment(&case.other).await;
    case.lock(3, case.now + MINUTE, case.now).await;
    assert_eq!(
        case.get(&case.other, case.now)
            .await
            .and_then(|record| record.locked_until),
        None
    );
}

/// Takes back one counted attempt.
/// [contract:lockout-store/release/takes-back-counted-attempt]
pub async fn release_takes_back_one_counted_attempt<F: LockoutStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.increments(2).await;
    case.release(MAX_ATTEMPTS).await;
    assert_eq!(case.failures(&case.user).await, 1);
    assert_eq!(case.increment(&case.user).await.failures, 2);
}

/// Leaves no count behind for the last attempt.
/// [contract:lockout-store/release/leaves-no-count-behind-last]
pub async fn release_leaves_no_count_behind_for_last_attempt<F: LockoutStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.increment(&case.user).await;
    case.release(MAX_ATTEMPTS).await;
    assert_eq!(case.failures(&case.user).await, 0);
    assert_eq!(case.increment(&case.user).await.failures, 1);
}

/// Never takes the count below zero.
/// [contract:lockout-store/release/never-takes-count-below-zero]
pub async fn release_never_takes_count_below_zero<F: LockoutStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.release(MAX_ATTEMPTS).await;
    case.release(MAX_ATTEMPTS).await;
    assert_eq!(case.failures(&case.user).await, 0);
    assert_eq!(case.increment(&case.user).await.failures, 1);
}

/// Drops the lock once the count falls below `max_attempts`.
/// [contract:lockout-store/release/drops-lock-once-count-falls]
pub async fn release_drops_lock_once_count_falls_below_max<F: LockoutStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.set(MAX_ATTEMPTS, Some(case.now + MINUTE)).await;
    case.release(MAX_ATTEMPTS).await;
    let record = case.get(&case.user, case.now).await;
    assert_eq!(record.map(|record| record.failures), Some(MAX_ATTEMPTS - 1));
    assert_eq!(
        record.and_then(|record| record.locked_until),
        None,
        "a lock the counted attempts no longer reach must not stand"
    );
}

/// Keeps the lock while the count still reaches `max_attempts`.
/// [contract:lockout-store/release/keeps-lock-count-still-reaches]
pub async fn release_keeps_lock_while_count_still_reaches_max<F: LockoutStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    let until = case.now + MINUTE;
    case.set(MAX_ATTEMPTS + 1, Some(until)).await;
    case.release(MAX_ATTEMPTS).await;
    assert_eq!(
        case.get(&case.user, case.now).await,
        Some(LockoutRecord::new(MAX_ATTEMPTS, Some(until)))
    );
}

/// Takes back exactly one attempt per release among concurrent attempts.
/// [contract:lockout-store/release/takes-back-exactly-attempt-per]
pub async fn release_takes_back_exactly_one_attempt_among_concurrent_attempts<
    F: LockoutStoreFixture,
>(
    fixture: &F,
) {
    let case = Case::new(fixture);
    case.increments(5).await;
    futures_util::future::join(
        futures_util::future::join_all((0..3).map(|_| case.release(100))),
        futures_util::future::join_all((0..3).map(|_| case.increment(&case.user))),
    )
    .await;
    assert_eq!(
        case.failures(&case.user).await,
        5,
        "a read-modify-write lets a release overwrite a concurrent attempt's count"
    );
}

/// Takes back one attempt per concurrent release.
/// [contract:lockout-store/release/takes-back-attempt-per-concurrent]
pub async fn release_takes_back_one_attempt_per_concurrent_release<F: LockoutStoreFixture>(
    fixture: &F,
) {
    let case = Case::new(fixture);
    case.increments(5).await;
    futures_util::future::join_all((0..3).map(|_| case.release(100))).await;
    assert_eq!(
        case.failures(&case.user).await,
        2,
        "a read-modify-write lets concurrent releases share one decrement"
    );
}

/// Leaves a record whose lock has expired as it is.
/// [contract:lockout-store/release/leaves-record-whose-lock-has]
pub async fn release_leaves_record_whose_lock_expired<F: LockoutStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.set(MAX_ATTEMPTS, Some(case.now - MS)).await;
    case.release(MAX_ATTEMPTS).await;
    assert_eq!(
        case.increment(&case.user).await.failures,
        1,
        "the expired lock's window is over, so the next attempt starts a fresh count"
    );
}

/// Releases only the account it is given.
/// [contract:lockout-store/release/releases-only-account-given]
pub async fn release_releases_only_account_given<F: LockoutStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.increment(&case.user).await;
    case.increment(&case.other).await;
    case.release(MAX_ATTEMPTS).await;
    assert_eq!(case.failures(&case.other).await, 1);
}

/// Drops the account's failures and lock.
/// [contract:lockout-store/clear/drops-accounts-failures-lock]
pub async fn clear_drops_accounts_failures_and_lock<F: LockoutStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.set(10, Some(case.now + MINUTE)).await;
    case.store.clear(&case.user).await.unwrap();
    assert_eq!(case.get(&case.user, case.now).await, None);
    assert_eq!(case.increment(&case.user).await.failures, 1);
}

/// Clears only the account it is given.
/// [contract:lockout-store/clear/clears-only-account-given]
pub async fn clear_clears_only_account_given<F: LockoutStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.increment(&case.user).await;
    case.increment(&case.other).await;
    case.store.clear(&case.user).await.unwrap();
    assert_eq!(case.failures(&case.other).await, 1);
}

/// Clearing an account with no record changes nothing.
/// [contract:lockout-store/clear/no-op-account-no-record]
pub async fn clear_is_no_op_for_account_with_no_record<F: LockoutStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.store.clear(&case.user).await.unwrap();
    assert_eq!(case.get(&case.user, case.now).await, None);
}
