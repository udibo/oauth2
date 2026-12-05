use std::num::{NonZeroU32, NonZeroUsize};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use futures_executor::block_on;

use super::*;
use crate::test_support::ManualClock;

const HOUR: Duration = Duration::from_secs(60 * 60);
const MINUTE: Duration = Duration::from_secs(60);

fn at(ms: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_millis(ms)
}

const NOW: u64 = 1_000_000;

struct Harness {
    clock: Arc<ManualClock>,
    store: Arc<MemoryLockoutStore>,
}

impl Harness {
    fn new() -> Self {
        Self::over(MemoryLockoutStore::new())
    }

    fn over(store: MemoryLockoutStore) -> Self {
        let clock = ManualClock::new();
        clock.set(at(NOW));
        Self {
            clock,
            store: Arc::new(store),
        }
    }

    fn lockout(&self, max_attempts: u32, lock_duration: Duration) -> DefaultAccountLockout {
        self.lockout_over(self.store.clone(), max_attempts, lock_duration)
    }

    fn lockout_over(
        &self,
        store: Arc<dyn LockoutStore>,
        max_attempts: u32,
        lock_duration: Duration,
    ) -> DefaultAccountLockout {
        DefaultAccountLockout::new(store)
            .with_max_attempts(NonZeroU32::new(max_attempts).unwrap())
            .with_lock_duration(lock_duration)
            .with_clock(self.clock.clone())
    }

    fn set(&self, ms: u64) {
        self.clock.set(at(ms));
    }
}

fn result(
    failures: u32,
    locked: bool,
    just_locked: bool,
    locked_until: Option<u64>,
) -> LockoutFailureResult {
    LockoutFailureResult::new(failures, locked, just_locked, locked_until.map(at))
}

fn status(locked: bool, failures: u32, locked_until: Option<u64>) -> LockoutStatus {
    LockoutStatus::new(locked, failures, locked_until.map(at))
}

#[test]
fn locks_after_consecutive_failure_threshold() {
    block_on(async {
        let harness = Harness::new();
        let lockout = harness.lockout(3, MINUTE);
        assert!(!lockout.record_failure("u1").await.unwrap().locked);
        assert!(!lockout.record_failure("u1").await.unwrap().locked);
        assert_eq!(
            lockout.record_failure("u1").await.unwrap(),
            result(3, true, true, Some(NOW + 60_000))
        );
        harness.set(NOW + 1);
        assert_eq!(
            lockout.status("u1").await.unwrap(),
            status(true, 3, Some(NOW + 60_000))
        );
    });
}

#[test]
fn expired_lock_reads_unlocked_and_new_failure_starts_fresh() {
    block_on(async {
        let harness = Harness::new();
        let lockout = harness.lockout(2, Duration::from_secs(1));
        lockout.record_failure("u1").await.unwrap();
        lockout.record_failure("u1").await.unwrap();
        harness.set(NOW + 500);
        assert!(lockout.status("u1").await.unwrap().locked);
        harness.set(NOW + 1_001);
        assert!(!lockout.status("u1").await.unwrap().locked);
        harness.set(NOW + 2_000);
        assert_eq!(
            lockout.record_failure("u1").await.unwrap(),
            result(1, false, false, None)
        );
    });
}

#[test]
fn failures_during_active_lock_keep_it_without_retriggering() {
    block_on(async {
        let harness = Harness::new();
        let lockout = harness.lockout(2, MINUTE);
        lockout.record_failure("u1").await.unwrap();
        lockout.record_failure("u1").await.unwrap();
        harness.set(NOW + 10);
        assert_eq!(
            lockout.record_failure("u1").await.unwrap(),
            result(3, true, false, Some(NOW + 60_000))
        );
    });
}

#[test]
fn reset_clears_failures_and_lock() {
    block_on(async {
        let harness = Harness::new();
        let lockout = harness.lockout(2, MINUTE);
        lockout.record_failure("u1").await.unwrap();
        lockout.record_failure("u1").await.unwrap();
        lockout.reset("u1").await.unwrap();
        assert_eq!(lockout.status("u1").await.unwrap(), status(false, 0, None));
    });
}

#[test]
fn tracks_accounts_independently() {
    block_on(async {
        let harness = Harness::new();
        let lockout = harness.lockout(2, MINUTE);
        lockout.record_failure("u1").await.unwrap();
        lockout.record_failure("u1").await.unwrap();
        assert!(lockout.status("u1").await.unwrap().locked);
        assert!(!lockout.status("u2").await.unwrap().locked);
    });
}

#[test]
fn concurrent_failures_neither_lose_counts_nor_double_report_just_locked() {
    block_on(async {
        let harness = Harness::new();
        let lockout = harness.lockout(5, MINUTE);
        let results: Vec<LockoutFailureResult> =
            futures_util::future::join_all((0..8).map(|_| lockout.record_failure("u1")))
                .await
                .into_iter()
                .map(Result::unwrap)
                .collect();
        let mut failures: Vec<u32> = results.iter().map(|r| r.failures).collect();
        failures.sort_unstable();
        assert_eq!(failures, [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(results.iter().filter(|r| r.just_locked).count(), 1);
        harness.set(NOW + 1);
        assert!(lockout.status("u1").await.unwrap().locked);
    });
}

#[test]
fn admits_exactly_max_attempts_of_concurrent_reservations() {
    block_on(async {
        let harness = Harness::new();
        let lockout = harness.lockout(3, MINUTE);
        let results: Vec<LockoutFailureResult> =
            futures_util::future::join_all((0..10).map(|_| lockout.reserve_attempt("u1")))
                .await
                .into_iter()
                .map(Result::unwrap)
                .collect();
        let mut admitted: Vec<u32> = results
            .iter()
            .filter(|r| !r.locked || r.just_locked)
            .map(|r| r.failures)
            .collect();
        admitted.sort_unstable();
        assert_eq!(admitted, [1, 2, 3]);
        assert_eq!(results.iter().filter(|r| r.just_locked).count(), 1);
    });
}

#[test]
fn refuses_reservation_against_active_lock_without_moving_it() {
    block_on(async {
        let harness = Harness::new();
        let lockout = harness.lockout(2, MINUTE);
        lockout.reserve_attempt("u1").await.unwrap();
        lockout.reserve_attempt("u1").await.unwrap();
        harness.set(NOW + 5_000);
        assert_eq!(
            lockout.reserve_attempt("u1").await.unwrap(),
            result(3, true, false, Some(NOW + 60_000))
        );
    });
}

/// Runs `before` ahead of the inner store's `lock` when the lock is for
/// `failures` attempts, so a test can interleave another caller there.
struct BeforeLock<H> {
    inner: Arc<MemoryLockoutStore>,
    failures: Option<u32>,
    before: H,
}

#[async_trait]
trait Interleave: Send + Sync {
    async fn run(&self);
}

#[async_trait]
impl<H: Interleave> LockoutStore for BeforeLock<H> {
    async fn get(
        &self,
        user_id: &str,
        now: SystemTime,
    ) -> Result<Option<LockoutRecord>, IdentityError> {
        self.inner.get(user_id, now).await
    }

    async fn increment(
        &self,
        user_id: &str,
        now: SystemTime,
    ) -> Result<LockoutRecord, IdentityError> {
        self.inner.increment(user_id, now).await
    }

    async fn set(&self, user_id: &str, record: LockoutRecord) -> Result<(), IdentityError> {
        self.inner.set(user_id, record).await
    }

    async fn lock(
        &self,
        user_id: &str,
        failures: u32,
        locked_until: SystemTime,
        now: SystemTime,
    ) -> Result<Option<SystemTime>, IdentityError> {
        if self.failures.is_none_or(|expected| expected == failures) {
            self.before.run().await;
        }
        self.inner.lock(user_id, failures, locked_until, now).await
    }

    async fn release(
        &self,
        user_id: &str,
        max_attempts: u32,
        now: SystemTime,
    ) -> Result<(), IdentityError> {
        self.inner.release(user_id, max_attempts, now).await
    }

    async fn clear(&self, user_id: &str) -> Result<(), IdentityError> {
        self.inner.clear(user_id).await
    }
}

struct OverBudget(
    DefaultAccountLockout,
    std::sync::Mutex<Option<LockoutFailureResult>>,
);

#[async_trait]
impl Interleave for OverBudget {
    async fn run(&self) {
        let attempt = self.0.reserve_attempt("u1").await.unwrap();
        *self.1.lock().unwrap() = Some(attempt);
    }
}

struct Reset(Arc<MemoryLockoutStore>);

#[async_trait]
impl Interleave for Reset {
    async fn run(&self) {
        self.0.clear("u1").await.unwrap();
    }
}

struct Refuse;

#[async_trait]
impl Interleave for Refuse {
    async fn run(&self) {}
}

#[test]
fn keeps_reported_lock_end_when_later_over_budget_attempt_locks_too() {
    block_on(async {
        let harness = Harness::new();
        let lockout = harness.lockout(3, MINUTE);
        harness.set(1000);
        for _ in 0..3 {
            lockout.reserve_attempt("u1").await.unwrap();
        }
        harness.set(1001);
        assert_eq!(
            lockout.reserve_attempt("u1").await.unwrap(),
            result(4, true, false, Some(61_000))
        );
        assert_eq!(
            lockout.status("u1").await.unwrap(),
            status(true, 4, Some(61_000))
        );
    });
}

#[test]
fn reports_stored_lock_end_when_over_budget_lock_lands_before_threshold_lock() {
    block_on(async {
        let harness = Harness::new();
        let over_budget_clock = ManualClock::new();
        over_budget_clock.set(at(1001));
        let over_budget = DefaultAccountLockout::new(harness.store.clone())
            .with_max_attempts(NonZeroU32::new(3).unwrap())
            .with_lock_duration(MINUTE)
            .with_clock(over_budget_clock);
        let store = Arc::new(BeforeLock {
            inner: harness.store.clone(),
            failures: Some(3),
            before: OverBudget(over_budget, std::sync::Mutex::default()),
        });
        let lockout = harness.lockout_over(store.clone(), 3, MINUTE);
        harness.set(1000);
        lockout.reserve_attempt("u1").await.unwrap();
        lockout.reserve_attempt("u1").await.unwrap();

        let threshold = lockout.reserve_attempt("u1").await.unwrap();

        assert_eq!(
            *store.before.1.lock().unwrap(),
            Some(result(4, true, false, Some(61_001)))
        );
        assert_eq!(threshold, result(3, true, true, Some(61_001)));
        harness.set(1001);
        assert_eq!(
            lockout.status("u1").await.unwrap().locked_until,
            Some(at(61_001))
        );
    });
}

#[test]
fn starts_new_lock_reported_once_after_released_attempt_undid_last_one() {
    block_on(async {
        let harness = Harness::new();
        let lockout = harness.lockout(2, MINUTE);
        harness.set(1000);
        lockout.reserve_attempt("u1").await.unwrap();
        let first = lockout.reserve_attempt("u1").await.unwrap();
        lockout.release_attempt("u1").await.unwrap();
        assert_eq!(lockout.status("u1").await.unwrap(), status(false, 1, None));
        harness.set(5000);
        let second = lockout.reserve_attempt("u1").await.unwrap();
        assert_eq!(first.locked_until, Some(at(61_000)));
        assert_eq!(second, result(2, true, true, Some(65_000)));
    });
}

#[test]
fn does_not_relock_account_reset_while_over_budget_attempt_was_locking() {
    block_on(async {
        let harness = Harness::new();
        let store = Arc::new(BeforeLock {
            inner: harness.store.clone(),
            failures: None,
            before: Reset(harness.store.clone()),
        });
        let lockout = harness.lockout_over(store, 3, MINUTE);
        for _ in 0..3 {
            harness.store.increment("u1", at(NOW)).await.unwrap();
        }
        assert_eq!(
            lockout.reserve_attempt("u1").await.unwrap(),
            result(1, false, false, None),
            "the attempt is counted again against the record the reset left"
        );
        harness.set(NOW + 1);
        assert_eq!(
            lockout.status("u1").await.unwrap(),
            status(false, 1, None),
            "a lock computed before the reset must not land after it"
        );
    });
}

#[test]
fn reports_no_new_lock_when_reset_lands_before_threshold_lock() {
    block_on(async {
        let harness = Harness::new();
        let store = Arc::new(BeforeLock {
            inner: harness.store.clone(),
            failures: None,
            before: Reset(harness.store.clone()),
        });
        let lockout = harness.lockout_over(store, 3, MINUTE);
        for _ in 0..2 {
            harness.store.increment("u1", at(NOW)).await.unwrap();
        }
        assert!(
            !lockout.reserve_attempt("u1").await.unwrap().just_locked,
            "the lockout event fires only for a lock that exists"
        );
        harness.set(NOW + 1);
        assert!(!lockout.status("u1").await.unwrap().locked);
    });
}

/// Refuses every lock and counts increments.
struct RefusingStore {
    inner: Arc<MemoryLockoutStore>,
    increments: std::sync::atomic::AtomicU32,
}

#[async_trait]
impl LockoutStore for RefusingStore {
    async fn get(
        &self,
        user_id: &str,
        now: SystemTime,
    ) -> Result<Option<LockoutRecord>, IdentityError> {
        self.inner.get(user_id, now).await
    }

    async fn increment(
        &self,
        user_id: &str,
        now: SystemTime,
    ) -> Result<LockoutRecord, IdentityError> {
        self.increments
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.increment(user_id, now).await
    }

    async fn set(&self, user_id: &str, record: LockoutRecord) -> Result<(), IdentityError> {
        self.inner.set(user_id, record).await
    }

    async fn lock(
        &self,
        _user_id: &str,
        _failures: u32,
        _locked_until: SystemTime,
        _now: SystemTime,
    ) -> Result<Option<SystemTime>, IdentityError> {
        Refuse.run().await;
        Ok(None)
    }

    async fn release(
        &self,
        user_id: &str,
        max_attempts: u32,
        now: SystemTime,
    ) -> Result<(), IdentityError> {
        self.inner.release(user_id, max_attempts, now).await
    }

    async fn clear(&self, user_id: &str) -> Result<(), IdentityError> {
        self.inner.clear(user_id).await
    }
}

#[test]
fn admits_attempt_unlocked_when_recounts_lock_is_refused_too() {
    block_on(async {
        let harness = Harness::new();
        let store = Arc::new(RefusingStore {
            inner: harness.store.clone(),
            increments: std::sync::atomic::AtomicU32::new(0),
        });
        let lockout = harness.lockout_over(store.clone(), 2, MINUTE);
        harness.store.increment("u1", at(NOW)).await.unwrap();
        let attempt = lockout.reserve_attempt("u1").await.unwrap();
        assert_eq!(
            store.increments.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "a refused lock is retried against one fresh count, never looped"
        );
        assert_eq!(attempt, result(3, false, false, None));
        assert!(!lockout.status("u1").await.unwrap().locked);
    });
}

#[test]
fn two_instances_sharing_a_store_agree() {
    block_on(async {
        let harness = Harness::new();
        let first = harness.lockout(3, MINUTE);
        let second = harness.lockout(3, MINUTE);
        first.record_failure("u1").await.unwrap();
        second.record_failure("u1").await.unwrap();
        assert!(first.record_failure("u1").await.unwrap().just_locked);
        harness.set(NOW + 1);
        assert_eq!(
            second.status("u1").await.unwrap(),
            status(true, 3, Some(NOW + 60_000))
        );
        second.reset("u1").await.unwrap();
        assert_eq!(first.status("u1").await.unwrap(), status(false, 0, None));
    });
}

#[test]
fn release_takes_back_one_reserved_attempt() {
    block_on(async {
        let harness = Harness::new();
        let lockout = harness.lockout(3, MINUTE);
        lockout.reserve_attempt("u1").await.unwrap();
        lockout.reserve_attempt("u1").await.unwrap();
        assert!(lockout.release_attempt("u1").await.unwrap());
        assert_eq!(lockout.status("u1").await.unwrap(), status(false, 1, None));
    });
}

#[test]
fn release_drops_lock_released_attempts_count_created() {
    block_on(async {
        let harness = Harness::new();
        let lockout = harness.lockout(3, MINUTE);
        for _ in 0..3 {
            lockout.reserve_attempt("u1").await.unwrap();
        }
        assert!(lockout.status("u1").await.unwrap().locked);
        lockout.release_attempt("u1").await.unwrap();
        assert_eq!(lockout.status("u1").await.unwrap(), status(false, 2, None));
        assert!(
            lockout.reserve_attempt("u1").await.unwrap().just_locked,
            "the next counted attempt reaches the threshold again and announces it"
        );
    });
}

#[test]
fn release_keeps_lock_remaining_attempts_still_reach() {
    block_on(async {
        let harness = Harness::new();
        let lockout = harness.lockout(3, MINUTE);
        for _ in 0..4 {
            lockout.reserve_attempt("u1").await.unwrap();
        }
        lockout.release_attempt("u1").await.unwrap();
        assert_eq!(
            lockout.status("u1").await.unwrap(),
            status(true, 3, Some(NOW + 60_000))
        );
    });
}

#[test]
fn release_leaves_account_with_no_record_untouched() {
    block_on(async {
        let harness = Harness::new();
        let lockout = harness.lockout(3, MINUTE);
        assert!(lockout.release_attempt("u1").await.unwrap());
        assert_eq!(harness.store.get("u1", at(NOW)).await.unwrap(), None);
    });
}

fn failures(count: u32) -> Option<LockoutRecord> {
    Some(LockoutRecord::new(count, None))
}

fn store_with(ttl: Option<Duration>, max_entries: Option<usize>) -> MemoryLockoutStore {
    MemoryLockoutStore::new()
        .with_ttl(ttl)
        .with_max_entries(max_entries.and_then(NonZeroUsize::new))
}

#[test]
fn memory_store_drops_record_idle_past_its_ttl() {
    block_on(async {
        let store = store_with(Some(HOUR), Some(10_000));
        let hour = 3_600_000;
        store.increment("u1", at(NOW)).await.unwrap();
        store.increment("u1", at(NOW + 10)).await.unwrap();
        assert_eq!(
            store.get("u1", at(NOW + hour + 9)).await.unwrap(),
            failures(2)
        );
        assert_eq!(store.get("u1", at(NOW + hour + 10)).await.unwrap(), None);
        assert!(store.is_empty());
    });
}

#[test]
fn memory_store_starts_fresh_count_after_ttl() {
    block_on(async {
        let store = store_with(Some(HOUR), Some(10_000));
        store.increment("u1", at(NOW)).await.unwrap();
        store.increment("u1", at(NOW)).await.unwrap();
        assert_eq!(
            store.increment("u1", at(NOW + 3_600_000)).await.unwrap(),
            LockoutRecord::new(1, None)
        );
    });
}

#[test]
fn memory_store_keeps_record_past_ttl_while_locked() {
    block_on(async {
        let harness = Harness::over(store_with(Some(HOUR), Some(10_000)));
        let lockout = harness.lockout(2, 3 * HOUR);
        lockout.record_failure("u1").await.unwrap();
        lockout.record_failure("u1").await.unwrap();
        harness.set(NOW + 2 * 3_600_000);
        assert!(lockout.status("u1").await.unwrap().locked);
        assert!(lockout.record_failure("u1").await.unwrap().locked);
        assert_eq!(
            harness
                .store
                .get("u1", at(NOW + 4 * 3_600_000))
                .await
                .unwrap(),
            None
        );
    });
}

#[test]
fn memory_store_defaults_to_24_hour_ttl() {
    block_on(async {
        let store = MemoryLockoutStore::new();
        let day = 24 * 3_600_000;
        store.increment("u1", at(NOW)).await.unwrap();
        assert_eq!(
            store.get("u1", at(NOW + day - 1)).await.unwrap(),
            failures(1)
        );
        assert_eq!(store.get("u1", at(NOW + day)).await.unwrap(), None);
    });
}

#[test]
fn memory_store_ignores_zero_ttl_and_keeps_without_one() {
    block_on(async {
        let store = MemoryLockoutStore::new().with_ttl(Some(Duration::ZERO));
        store.increment("u1", at(NOW)).await.unwrap();
        assert_eq!(
            store.increment("u1", at(NOW)).await.unwrap(),
            LockoutRecord::new(2, None),
            "a zero TTL would forget every attempt as it is counted"
        );
        let forever = MemoryLockoutStore::new().with_ttl(None);
        forever.increment("u1", at(NOW)).await.unwrap();
        assert_eq!(
            forever
                .get("u1", at(NOW + 365 * 24 * 3_600_000))
                .await
                .unwrap(),
            failures(1)
        );
    });
}

#[test]
fn memory_store_sweeps_expired_records_as_failures_accumulate() {
    block_on(async {
        let store = store_with(Some(HOUR), Some(10_000));
        for i in 0..50 {
            store
                .increment(&format!("idle:{i}"), at(NOW))
                .await
                .unwrap();
        }
        assert_eq!(store.len(), 50);
        for _ in 0..1_000 {
            store
                .increment("active", at(NOW + 2 * 3_600_000))
                .await
                .unwrap();
        }
        assert_eq!(store.len(), 1);
    });
}

#[test]
fn memory_store_holds_at_most_max_entries() {
    block_on(async {
        let store = store_with(Some(24 * HOUR), Some(100));
        for i in 0..1_000 {
            store
                .increment(&format!("u{i}"), at(NOW + i))
                .await
                .unwrap();
        }
        assert_eq!(store.len(), 100);
        assert_eq!(
            store.get("u999", at(NOW + 1_000)).await.unwrap(),
            failures(1)
        );
    });
}

#[test]
fn memory_store_defaults_to_10000_record_cap() {
    block_on(async {
        let store = MemoryLockoutStore::new();
        for i in 0..10_050 {
            store.increment(&format!("u{i}"), at(NOW)).await.unwrap();
        }
        assert_eq!(store.len(), 10_000);
    });
}

#[test]
fn memory_store_without_cap_never_evicts_by_count() {
    block_on(async {
        let store = store_with(None, None);
        for i in 0..10_050 {
            store.increment(&format!("u{i}"), at(NOW)).await.unwrap();
        }
        assert_eq!(store.len(), 10_050);
    });
}

#[test]
fn memory_store_reclaims_expired_records_before_evicting_live_ones() {
    block_on(async {
        let store = store_with(Some(HOUR), Some(3));
        let hour = 3_600_000;
        for _ in 0..3 {
            store.increment("expired", at(NOW)).await.unwrap();
        }
        store.increment("live-a", at(NOW + hour - 1)).await.unwrap();
        store.increment("live-b", at(NOW + hour - 1)).await.unwrap();
        store.increment("new", at(NOW + hour)).await.unwrap();
        assert_eq!(store.get("expired", at(NOW + hour)).await.unwrap(), None);
        assert_eq!(
            store.get("live-a", at(NOW + hour)).await.unwrap(),
            failures(1)
        );
        assert_eq!(
            store.get("live-b", at(NOW + hour)).await.unwrap(),
            failures(1)
        );
    });
}

#[test]
fn memory_store_evicts_fewest_failures_first() {
    block_on(async {
        let store = store_with(Some(24 * HOUR), Some(2));
        store.increment("warm", at(NOW)).await.unwrap();
        store.increment("warm", at(NOW)).await.unwrap();
        store.increment("cold", at(NOW + 1)).await.unwrap();
        store.increment("new", at(NOW + 2)).await.unwrap();
        assert_eq!(store.get("warm", at(NOW + 2)).await.unwrap(), failures(2));
        assert_eq!(store.get("cold", at(NOW + 2)).await.unwrap(), None);
    });
}

#[test]
fn memory_store_evicts_unlocked_record_before_locked_one() {
    block_on(async {
        let harness = Harness::over(store_with(Some(24 * HOUR), Some(2)));
        let lockout = harness.lockout(2, HOUR);
        lockout.record_failure("locked").await.unwrap();
        lockout.record_failure("locked").await.unwrap();
        for _ in 0..5 {
            harness.store.increment("busy", at(NOW)).await.unwrap();
        }
        harness.store.increment("new", at(NOW + 1)).await.unwrap();
        harness.set(NOW + 1);
        assert!(lockout.status("locked").await.unwrap().locked);
        assert_eq!(harness.store.get("busy", at(NOW + 1)).await.unwrap(), None);
    });
}

#[test]
fn memory_store_evicts_longest_idle_among_equal_failures() {
    block_on(async {
        let store = store_with(Some(24 * HOUR), Some(2));
        store.increment("idle", at(NOW)).await.unwrap();
        store.increment("recent", at(NOW + 10)).await.unwrap();
        store.increment("new", at(NOW + 20)).await.unwrap();
        assert_eq!(store.get("idle", at(NOW + 20)).await.unwrap(), None);
        assert_eq!(
            store.get("recent", at(NOW + 20)).await.unwrap(),
            failures(1)
        );
    });
}

#[test]
fn memory_store_evicts_lock_ending_soonest_once_only_locks_remain() {
    block_on(async {
        let harness = Harness::over(store_with(Some(24 * HOUR), Some(2)));
        let lockout = harness.lockout(1, HOUR);
        lockout.record_failure("ends-first").await.unwrap();
        harness.set(NOW + 10);
        lockout.record_failure("ends-last").await.unwrap();
        harness.store.increment("new", at(NOW + 20)).await.unwrap();
        harness.set(NOW + 20);
        assert!(!lockout.status("ends-first").await.unwrap().locked);
        assert_eq!(
            lockout.status("ends-last").await.unwrap(),
            status(true, 1, Some(NOW + 10 + 3_600_000))
        );
    });
}

#[test]
fn memory_store_keeps_lock_through_flood_against_other_accounts() {
    block_on(async {
        let harness = Harness::over(store_with(Some(24 * HOUR), Some(100)));
        let lockout = harness.lockout(3, HOUR);
        for _ in 0..3 {
            lockout.record_failure("victim").await.unwrap();
        }
        harness.set(NOW + 1);
        for i in 0..5_000 {
            lockout.record_failure(&format!("other-{i}")).await.unwrap();
        }
        harness.set(NOW + 2);
        assert!(lockout.status("victim").await.unwrap().locked);
        assert_eq!(harness.store.len(), 100);
    });
}

#[test]
fn memory_store_set_times_new_record_from_its_clock() {
    block_on(async {
        let clock = ManualClock::new();
        clock.set(at(NOW));
        let store = store_with(Some(HOUR), Some(10)).with_clock(clock);
        store.set("u1", LockoutRecord::new(4, None)).await.unwrap();
        assert_eq!(
            store.get("u1", at(NOW + 3_599_999)).await.unwrap(),
            failures(4)
        );
        assert_eq!(store.get("u1", at(NOW + 3_600_000)).await.unwrap(), None);
    });
}

#[test]
fn a_permanent_lock_does_not_overflow_the_clock() {
    block_on(async {
        let harness = Harness::new();
        let lockout = harness.lockout(1, Duration::MAX);
        let result = lockout.record_failure("u1").await.unwrap();
        assert!(result.just_locked);
        harness.set(NOW + 10 * 365 * 24 * 3_600_000);
        assert!(lockout.status("u1").await.unwrap().locked);
    });
}
