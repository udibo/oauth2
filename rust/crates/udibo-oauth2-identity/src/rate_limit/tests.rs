use std::sync::Mutex as StdMutex;

use futures_executor::block_on;
use futures_util::future::join_all;

use super::*;
use crate::test_support::ManualClock;

const SECOND: Duration = Duration::from_secs(1);

fn limiter(
    limit: u64,
    store: Arc<dyn RateLimitStore>,
    clock: &Arc<ManualClock>,
) -> DefaultRateLimiter {
    DefaultRateLimiter::new(store)
        .with_limit(limit)
        .with_window(SECOND)
        .with_clock(clock.clone())
}

fn check(limiter: &DefaultRateLimiter, key: &str) -> RateLimitResult {
    block_on(limiter.check(key)).unwrap()
}

#[test]
fn two_limiters_sharing_a_store_agree_on_the_limit() {
    let clock = ManualClock::new();
    let store: Arc<dyn RateLimitStore> = Arc::new(MemoryRateLimitStore::new());
    let first = limiter(3, store.clone(), &clock);
    let second = limiter(3, store, &clock);
    let t0 = clock.now();
    assert_eq!(check(&first, "signin:a").remaining, 2);
    assert_eq!(check(&second, "signin:a").remaining, 1);
    assert!(check(&first, "signin:a").allowed);
    clock.advance(Duration::from_millis(400));
    assert_eq!(
        check(&second, "signin:a"),
        RateLimitResult::new(false, 0, t0 + SECOND, Duration::from_millis(600))
    );
    block_on(first.reset("signin:a")).unwrap();
    assert!(check(&second, "signin:a").allowed);
}

fn t0() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_millis(1_000_000)
}

fn increment(
    store: &MemoryRateLimitStore,
    key: &str,
    window: Duration,
    now: SystemTime,
) -> RateLimitHit {
    block_on(store.increment(key, window, now)).unwrap()
}

#[test]
fn sweeps_lapsed_buckets_as_writes_accumulate() {
    let store = MemoryRateLimitStore::new();
    for i in 0..50 {
        increment(&store, &format!("lapsing:{i}"), SECOND, t0());
    }
    assert_eq!(store.len(), 50);
    let later = t0() + Duration::from_secs(2);
    for _ in 0..1_000 {
        increment(&store, "still-live", Duration::from_secs(60), later);
    }
    assert_eq!(store.len(), 1);
}

#[test]
fn reclaims_lapsed_buckets_at_capacity_before_touching_live_ones() {
    let store = MemoryRateLimitStore::new();
    for i in 0..10_000 {
        increment(&store, &format!("lapsing:{i}"), SECOND, t0());
    }
    assert_eq!(store.len(), 10_000);
    let later = t0() + Duration::from_secs(5);
    for i in 0..5_000 {
        increment(&store, &format!("live:{i}"), Duration::from_secs(60), later);
    }
    assert_eq!(store.len(), 5_000);
    assert_eq!(
        increment(&store, "live:0", Duration::from_secs(60), later).count,
        2
    );
}

#[test]
fn evicts_the_coldest_bucket_first_when_every_bucket_is_live() {
    let store = MemoryRateLimitStore::new();
    let hour = Duration::from_secs(3600);
    increment(&store, "warm", hour, t0());
    increment(&store, "warm", hour, t0());
    for i in 0..10_000 {
        increment(&store, &format!("cold:{i}"), hour, t0());
    }
    assert_eq!(increment(&store, "warm", hour, t0()).count, 3);
    assert_eq!(
        increment(&store, "cold:9999", hour, t0()).count,
        2,
        "the newest cold keys survive, as a stable sort keeps them"
    );
}

#[test]
fn does_not_lose_counts_under_concurrent_increments() {
    let store = MemoryRateLimitStore::new();
    let hits = block_on(join_all(
        (0..100).map(|_| store.increment("k", Duration::from_secs(60), t0())),
    ));
    let mut counts: Vec<u64> = hits.into_iter().map(|hit| hit.unwrap().count).collect();
    counts.sort_unstable();
    assert_eq!(counts, (1..=100).collect::<Vec<u64>>());
}

struct Counting {
    allow_after: u64,
    hits: StdMutex<u64>,
    checks: StdMutex<Vec<String>>,
}

impl Counting {
    fn new(allow_after: u64) -> Self {
        Self {
            allow_after,
            hits: StdMutex::new(0),
            checks: StdMutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl RateLimiter for Counting {
    async fn check(&self, key: &str) -> Result<RateLimitResult, IdentityError> {
        self.checks.lock().unwrap().push(key.to_owned());
        let mut hits = self.hits.lock().unwrap();
        *hits += 1;
        let allowed = *hits <= self.allow_after;
        Ok(RateLimitResult::new(
            allowed,
            if allowed { self.allow_after - *hits } else { 0 },
            SystemTime::UNIX_EPOCH,
            if allowed {
                Duration::ZERO
            } else {
                Duration::from_millis(4_242)
            },
        ))
    }

    async fn reset(&self, _: &str) -> Result<(), IdentityError> {
        Ok(())
    }
}

fn enforce(
    limiter: &dyn RateLimiter,
    enforce: bool,
) -> (Result<(), IdentityError>, Vec<IdentityEvent>) {
    let events = StdMutex::new(Vec::new());
    let hook = |event: &IdentityEvent| events.lock().unwrap().push(event.clone());
    let build = |retry_after: Duration, enforced: bool| IdentityEvent::SignInRateLimited {
        identifier: "a@b.co".into(),
        retry_after,
        enforced,
    };
    let result = block_on(enforce_rate_limit(
        Some(limiter),
        "signin:a@b.co",
        "Too many attempts.",
        enforce,
        Some(RateLimitReport {
            event: &build,
            hook: Some(&hook),
            label: "test",
        }),
    ));
    (result, events.into_inner().unwrap())
}

#[test]
fn consults_the_limiter() {
    let limiter = Counting::new(1);
    enforce(&limiter, true).0.unwrap();
    assert_eq!(*limiter.checks.lock().unwrap(), ["signin:a@b.co"]);
}

#[test]
fn refuses_with_the_limiters_retry_after_once_it_blocks() {
    let (result, events) = enforce(&Counting::new(0), true);
    let error = result.unwrap_err();
    assert_eq!(error.code(), IdentityErrorCode::RateLimited);
    assert_eq!(error.retry_after(), Some(Duration::from_millis(4_242)));
    assert_eq!(error.message(), "Too many attempts.");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind(), "sign_in.rate_limited");
}

#[test]
fn still_throttles_a_flow_with_no_event_seam() {
    let limiter = Counting::new(0);
    let error = block_on(enforce_rate_limit(
        Some(&limiter),
        "otp:signin:a@b.co",
        "Too many attempts.",
        true,
        None,
    ))
    .unwrap_err();
    assert_eq!(error.code(), IdentityErrorCode::RateLimited);
    assert_eq!(error.retry_after(), Some(Duration::from_millis(4_242)));
    assert_eq!(*limiter.checks.lock().unwrap(), ["otp:signin:a@b.co"]);
}

#[test]
fn is_a_no_op_without_a_limiter() {
    block_on(enforce_rate_limit(None, "k", "m", true, None)).unwrap();
}
