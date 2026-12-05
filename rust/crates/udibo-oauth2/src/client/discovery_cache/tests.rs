#![allow(clippy::unwrap_used, reason = "tests fail by panicking")]

use std::sync::atomic::{AtomicUsize, Ordering};

use futures_executor::block_on;
use futures_util::FutureExt;
use futures_util::future::join_all;

use super::*;
use crate::error::ErrorCode;

const MINUTE: Duration = Duration::from_secs(60);

#[derive(Debug)]
struct TestClock(Mutex<SystemTime>);

impl TestClock {
    fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new(
            SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000),
        )))
    }

    fn advance(&self, by: Duration) {
        *self.0.lock().unwrap() += by;
    }
}

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        *self.0.lock().unwrap()
    }
}

#[derive(Default)]
struct Loads(AtomicUsize);

impl Loads {
    fn load(&self, issuer: &str) -> DiscoveryLoad<'_> {
        let issuer = issuer.to_owned();
        Box::pin(async move {
            self.0.fetch_add(1, Ordering::SeqCst);
            yield_once().await;
            Ok(AuthorizationServerMetadata::new(issuer))
        })
    }

    fn fail(&self) -> DiscoveryLoad<'_> {
        Box::pin(async move {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(OAuth2Error::new(ErrorCode::Server, "discovery failed"))
        })
    }

    fn count(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

async fn yield_once() {
    let mut yielded = false;
    std::future::poll_fn(|context| {
        if yielded {
            std::task::Poll::Ready(())
        } else {
            yielded = true;
            context.waker().wake_by_ref();
            std::task::Poll::Pending
        }
    })
    .await;
}

fn cache(clock: &Arc<TestClock>) -> MemoryDiscoveryCache {
    MemoryDiscoveryCache::new().with_clock(Arc::clone(clock) as Arc<dyn Clock>)
}

fn resolve(cache: &MemoryDiscoveryCache, loads: &Loads, issuer: &str) -> DiscoveryCacheEntry {
    block_on(cache.resolve(issuer, loads.load(issuer))).unwrap()
}

#[test]
fn loads_once_and_serves_the_entry_until_the_ttl_passes() {
    let clock = TestClock::new();
    let cache = cache(&clock);
    let loads = Loads::default();
    let first = resolve(&cache, &loads, "https://auth.example");
    assert_eq!(first.metadata.issuer, "https://auth.example");
    assert_eq!(first.expires_at, Some(clock.now() + DEFAULT_DISCOVERY_TTL));
    clock.advance(59 * MINUTE);
    resolve(&cache, &loads, "https://auth.example/");
    assert_eq!(loads.count(), 1);
    clock.advance(MINUTE);
    resolve(&cache, &loads, "https://auth.example");
    assert_eq!(loads.count(), 2);
}

#[test]
fn never_expires_without_a_ttl() {
    let clock = TestClock::new();
    let cache = cache(&clock).with_ttl(None);
    let loads = Loads::default();
    assert_eq!(
        resolve(&cache, &loads, "https://a.example").expires_at,
        None
    );
    clock.advance(365 * 24 * 60 * MINUTE);
    resolve(&cache, &loads, "https://a.example");
    assert_eq!(loads.count(), 1);
}

#[test]
fn does_not_cache_a_failed_load() {
    let clock = TestClock::new();
    let cache = cache(&clock);
    let loads = Loads::default();
    let error = block_on(cache.resolve("https://a.example", loads.fail())).unwrap_err();
    assert_eq!(error.code(), ErrorCode::Server);
    resolve(&cache, &loads, "https://a.example");
    resolve(&cache, &loads, "https://a.example");
    assert_eq!(loads.count(), 2);
}

#[test]
fn concurrent_misses_share_one_load() {
    let clock = TestClock::new();
    let cache = cache(&clock);
    let loads = Loads::default();
    let entries =
        block_on(join_all((0..5).map(|_| {
            cache.resolve("https://a.example", loads.load("https://a.example"))
        })));
    assert!(entries.iter().all(Result::is_ok));
    assert_eq!(loads.count(), 1);
    assert!(cache.lock().loading.is_empty());
}

#[test]
fn concurrent_misses_share_a_failed_load() {
    let clock = TestClock::new();
    let cache = cache(&clock);
    let loads = Loads::default();
    let failing = || -> DiscoveryLoad<'_> {
        Box::pin(async {
            loads.0.fetch_add(1, Ordering::SeqCst);
            yield_once().await;
            Err(OAuth2Error::new(ErrorCode::Server, "discovery failed"))
        })
    };
    let results = block_on(join_all(
        (0..3).map(|_| cache.resolve("https://a.example", failing())),
    ));
    assert_eq!(loads.count(), 1);
    for result in results {
        assert_eq!(result.unwrap_err().description(), Some("discovery failed"));
    }
    assert!(cache.lock().loading.is_empty());
    resolve(&cache, &loads, "https://a.example");
    assert_eq!(loads.count(), 2);
}

fn never_finishes(loads: &Loads) -> DiscoveryLoad<'_> {
    Box::pin(async {
        loads.0.fetch_add(1, Ordering::SeqCst);
        std::future::pending().await
    })
}

#[test]
fn a_waiter_runs_the_load_itself_when_the_loader_is_cancelled() {
    let clock = TestClock::new();
    let cache = cache(&clock);
    let loads = Loads::default();
    let mut loader = Box::pin(cache.resolve("https://a.example", never_finishes(&loads)));
    assert!((&mut loader).now_or_never().is_none());
    let mut waiter = Box::pin(cache.resolve("https://a.example", loads.load("https://a.example")));
    assert!((&mut waiter).now_or_never().is_none());
    drop(loader);
    let entry = block_on(waiter).unwrap();
    assert_eq!(entry.metadata.issuer, "https://a.example");
    assert_eq!(loads.count(), 2);
    assert!(cache.lock().loading.is_empty());
}

#[test]
fn a_cancelled_caller_leaves_no_load_behind() {
    let clock = TestClock::new();
    let cache = cache(&clock);
    let loads = Loads::default();
    let mut loader = Box::pin(cache.resolve("https://a.example", never_finishes(&loads)));
    assert!((&mut loader).now_or_never().is_none());
    assert_eq!(cache.lock().loading.len(), 1);
    drop(loader);
    assert!(cache.lock().loading.is_empty());
    resolve(&cache, &loads, "https://a.example");
    assert_eq!(loads.count(), 2);
}

#[test]
fn evicts_the_least_recently_used_issuer_over_the_cap() {
    let clock = TestClock::new();
    let cache = cache(&clock).with_max_entries(NonZeroUsize::new(2));
    let loads = Loads::default();
    resolve(&cache, &loads, "https://a.example");
    resolve(&cache, &loads, "https://b.example");
    resolve(&cache, &loads, "https://a.example");
    resolve(&cache, &loads, "https://c.example");
    assert_eq!(loads.count(), 3);
    resolve(&cache, &loads, "https://a.example");
    assert_eq!(loads.count(), 3);
    resolve(&cache, &loads, "https://b.example");
    assert_eq!(loads.count(), 4);
}

#[test]
fn holds_100_issuers_by_default() {
    let clock = TestClock::new();
    let cache = cache(&clock);
    let loads = Loads::default();
    for index in 0..101 {
        resolve(&cache, &loads, &format!("https://{index}.example"));
    }
    assert!(format!("{cache:?}").contains("entries: 100"));
}

#[test]
fn delete_and_clear_force_a_new_load() {
    let clock = TestClock::new();
    let cache = cache(&clock);
    let loads = Loads::default();
    resolve(&cache, &loads, "https://a.example");
    cache.delete("https://a.example/");
    resolve(&cache, &loads, "https://a.example");
    cache.clear();
    resolve(&cache, &loads, "https://a.example");
    assert_eq!(loads.count(), 3);
}

#[test]
fn a_shared_handle_resolves_through_the_same_cache() {
    let clock = TestClock::new();
    let cache = Arc::new(cache(&clock));
    let loads = Loads::default();
    block_on(cache.resolve("https://a.example", loads.load("https://a.example"))).unwrap();
    block_on(Arc::clone(&cache).resolve("https://a.example", loads.load("https://a.example")))
        .unwrap();
    assert_eq!(loads.count(), 1);
}
