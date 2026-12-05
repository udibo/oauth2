//! The `rate-limit-store` suite (`conformance/contracts/rate-limit-store.yaml`):
//! a [`RateLimitStore`] keeps a fixed window per key and hands every hit,
//! concurrent ones included, its own count.

use std::time::{Duration, SystemTime};

use udibo_oauth2::clock::{Clock, SystemClock};
use udibo_oauth2_identity::rate_limit::{RateLimitHit, RateLimitStore};

use super::Fixture;

/// Builds the store under test for the `rate-limit-store` suite.
pub trait RateLimitStoreFixture: Fixture {
    /// The store under test.
    fn rate_limit_store(&self) -> &dyn RateLimitStore;

    /// How far a window's `reset_at` may sit from one window after the hit
    /// that opened it, for a store that rounds times, such as to whole
    /// seconds. Defaults to one second.
    fn reset_at_tolerance(&self) -> Duration {
        Duration::from_secs(1)
    }

    /// The time the cases pass as `now`. Defaults to the system clock.
    fn now(&self) -> SystemTime {
        SystemClock.now()
    }
}

/// Expands to one test per `rate-limit-store` case, in a module named
/// `rate_limit_store_contract`, against a fresh store from `$fixture`, a
/// [`RateLimitStoreFixture`]. A second argument, such as `tokio::test`,
/// makes each case an `async fn` under that attribute.
#[macro_export]
macro_rules! run_rate_limit_store_contract_tests {
    ($fixture:ty $(, $attribute:meta)?) => {
        $crate::__contract_suite!(
            rate_limit_store_contract,
            rate_limit_store,
            ($fixture $(, $attribute)?),
            [
                opens_window_at_count_one,
                counts_up_within_window_without_moving_its_end,
                opens_fresh_window_once_previous_lapsed,
                counts_each_key_on_its_own,
                gives_every_concurrent_hit_its_own_count,
                reset_sends_key_back_to_fresh_window,
                reset_clears_only_key_given,
                reset_is_no_op_for_key_with_no_counter,
            ]
        );
    };
}

const KEY: &str = "signin:1.2.3.4";
const OTHER_KEY: &str = "signin:5.6.7.8";
const WINDOW: Duration = Duration::from_secs(60);

async fn hit<F: RateLimitStoreFixture>(fixture: &F, key: &str, now: SystemTime) -> RateLimitHit {
    fixture
        .rate_limit_store()
        .increment(key, WINDOW, now)
        .await
        .unwrap()
}

fn assert_ends_one_window_after<F: RateLimitStoreFixture>(
    fixture: &F,
    hit: &RateLimitHit,
    start: SystemTime,
) {
    let expected = start + WINDOW;
    let off = hit
        .reset_at
        .duration_since(expected)
        .or_else(|_| expected.duration_since(hit.reset_at))
        .unwrap();
    assert!(
        off <= fixture.reset_at_tolerance(),
        "the window must end one window after the hit that opened it; it is off by {off:?}"
    );
}

/// The first hit opens a window at count 1 that ends one window from now.
/// [contract:rate-limit-store/increment/opens-window-count-1-ends]
pub async fn opens_window_at_count_one<F: RateLimitStoreFixture>(fixture: &F) {
    let now = fixture.now();
    let result = hit(fixture, KEY, now).await;
    assert_eq!(result.count, 1);
    assert_ends_one_window_after(fixture, &result, now);
}

/// Counts up within the window without moving its end.
/// [contract:rate-limit-store/increment/counts-up-within-window-without]
pub async fn counts_up_within_window_without_moving_its_end<F: RateLimitStoreFixture>(fixture: &F) {
    let now = fixture.now();
    let first = hit(fixture, KEY, now).await;
    let second = hit(fixture, KEY, now + Duration::from_millis(10)).await;
    let third = hit(fixture, KEY, now + Duration::from_millis(20)).await;
    assert_eq!([second.count, third.count], [2, 3]);
    assert_eq!(
        [second.reset_at, third.reset_at],
        [first.reset_at, first.reset_at],
        "a fixed window ends when it ends: hits inside it must not push the reset out"
    );
}

/// Opens a fresh window once the previous one has lapsed.
/// [contract:rate-limit-store/increment/opens-fresh-window-once-previous]
pub async fn opens_fresh_window_once_previous_lapsed<F: RateLimitStoreFixture>(fixture: &F) {
    let first = hit(fixture, KEY, fixture.now()).await;
    let after = first.reset_at + Duration::from_millis(1);
    let result = hit(fixture, KEY, after).await;
    assert_eq!(result.count, 1);
    assert_ends_one_window_after(fixture, &result, after);
}

/// Counts each key on its own.
/// [contract:rate-limit-store/increment/counts-each-key-own]
pub async fn counts_each_key_on_its_own<F: RateLimitStoreFixture>(fixture: &F) {
    let now = fixture.now();
    hit(fixture, KEY, now).await;
    hit(fixture, KEY, now).await;
    assert_eq!(hit(fixture, OTHER_KEY, now).await.count, 1);
}

/// Gives every concurrent hit its own count, and loses none.
/// [contract:rate-limit-store/increment/gives-every-concurrent-hit-own]
pub async fn gives_every_concurrent_hit_its_own_count<F: RateLimitStoreFixture>(fixture: &F) {
    let now = fixture.now();
    let mut counts: Vec<u64> =
        futures_util::future::join_all((0..5).map(|_| hit(fixture, KEY, now)))
            .await
            .into_iter()
            .map(|result| result.count)
            .collect();
    counts.sort_unstable();
    assert_eq!(
        counts,
        [1, 2, 3, 4, 5],
        "the limiter decides on the returned count: concurrent hits sharing a \
         count are exactly the burst that slips past the threshold"
    );
    assert_eq!(
        hit(fixture, KEY, now).await.count,
        6,
        "no hit may be lost to a stale read"
    );
}

/// `reset` sends the key back to a fresh window.
/// [contract:rate-limit-store/reset/sends-key-back-fresh-window]
pub async fn reset_sends_key_back_to_fresh_window<F: RateLimitStoreFixture>(fixture: &F) {
    let now = fixture.now();
    hit(fixture, KEY, now).await;
    hit(fixture, KEY, now).await;
    fixture.rate_limit_store().reset(KEY).await.unwrap();
    let result = hit(fixture, KEY, now).await;
    assert_eq!(result.count, 1);
    assert_ends_one_window_after(fixture, &result, now);
}

/// `reset` clears only the key it is given.
/// [contract:rate-limit-store/reset/clears-only-key-given]
pub async fn reset_clears_only_key_given<F: RateLimitStoreFixture>(fixture: &F) {
    let now = fixture.now();
    hit(fixture, KEY, now).await;
    hit(fixture, OTHER_KEY, now).await;
    fixture.rate_limit_store().reset(KEY).await.unwrap();
    assert_eq!(hit(fixture, OTHER_KEY, now).await.count, 2);
}

/// `reset` of a key with no counter changes nothing.
/// [contract:rate-limit-store/reset/no-op-key-no-counter]
pub async fn reset_is_no_op_for_key_with_no_counter<F: RateLimitStoreFixture>(fixture: &F) {
    fixture
        .rate_limit_store()
        .reset("never-seen")
        .await
        .unwrap();
    assert_eq!(hit(fixture, "never-seen", fixture.now()).await.count, 1);
}
