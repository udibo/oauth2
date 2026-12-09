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

struct Reset(Arc<MemoryLockoutStore>);

#[async_trait]
impl Interleave for Reset {
    async fn run(&self) {
        self.0.clear("u1").await.unwrap();
    }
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

fn failures(count: u32) -> Option<LockoutRecord> {
    Some(LockoutRecord::new(count, None))
}

fn store_with(ttl: Option<Duration>, max_entries: Option<usize>) -> MemoryLockoutStore {
    MemoryLockoutStore::new()
        .with_ttl(ttl)
        .with_max_entries(max_entries.and_then(NonZeroUsize::new))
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
