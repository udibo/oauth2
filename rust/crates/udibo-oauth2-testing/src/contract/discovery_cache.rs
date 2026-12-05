//! The `discovery-cache` suite (`conformance/contracts/discovery-cache.yaml`):
//! a [`DiscoveryCache`](udibo_oauth2::client::DiscoveryCache) serves a fresh
//! entry without loading again, never keeps a failed load, and, when it
//! coalesces loads, gives every caller that overlaps one load that load's
//! outcome, failure included.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::Poll;

use udibo_oauth2::client::DiscoveryLoad;
use udibo_oauth2::error::{ErrorCode, OAuth2Error};
use udibo_oauth2::models::AuthorizationServerMetadata;

use super::{DiscoveryCacheFixture, yield_now};

/// Expands to one test per `discovery-cache` case, in a module named
/// `discovery_cache_contract`, against a fresh cache from `$fixture`, a
/// [`DiscoveryCacheFixture`](crate::contract::DiscoveryCacheFixture). A
/// second argument, such as `tokio::test`, makes each case an `async fn`
/// under that attribute.
#[macro_export]
macro_rules! run_discovery_cache_contract_tests {
    ($fixture:ty $(, $attribute:meta)?) => {
        $crate::__contract_suite!(
            discovery_cache_contract,
            discovery_cache,
            ($fixture $(, $attribute)?),
            [
                serves_fresh_entry_without_loading,
                does_not_keep_failed_load,
                gives_overlapping_caller_the_loads_metadata,
                gives_overlapping_caller_the_failed_loads_error,
                cancelling_a_follower_keeps_the_shared_load,
                loads_not_coalesced,
            ]
        );
    };
}

const ISSUER: &str = "https://contract.example";

/// Event-loop turns a second caller gets to register before the held load
/// is released.
const REGISTER_TURNS: usize = 8;

fn metadata() -> AuthorizationServerMetadata {
    let mut metadata = AuthorizationServerMetadata::new(ISSUER);
    metadata.authorization_endpoint = Some(format!("{ISSUER}/authorize"));
    metadata.token_endpoint = Some(format!("{ISSUER}/token"));
    metadata
}

fn unreachable() -> OAuth2Error {
    OAuth2Error::new(ErrorCode::TemporarilyUnavailable, "issuer unreachable")
}

fn counted(
    calls: &AtomicUsize,
    outcome: Result<AuthorizationServerMetadata, OAuth2Error>,
) -> DiscoveryLoad<'_> {
    Box::pin(async move {
        calls.fetch_add(1, Ordering::SeqCst);
        outcome
    })
}

#[derive(Default)]
struct Held {
    calls: AtomicUsize,
    started: AtomicBool,
    released: AtomicBool,
}

impl Held {
    fn load(
        self: &Arc<Self>,
        outcome: Result<AuthorizationServerMetadata, OAuth2Error>,
    ) -> DiscoveryLoad<'static> {
        let held = Arc::clone(self);
        Box::pin(async move {
            held.calls.fetch_add(1, Ordering::SeqCst);
            held.started.store(true, Ordering::SeqCst);
            while !held.released.load(Ordering::SeqCst) {
                yield_now().await;
            }
            outcome
        })
    }

    async fn started(&self) {
        while !self.started.load(Ordering::SeqCst) {
            yield_now().await;
        }
    }

    fn open(&self) {
        self.released.store(true, Ordering::SeqCst);
    }

    async fn release(&self) {
        self.started().await;
        for _ in 0..REGISTER_TURNS {
            yield_now().await;
        }
        self.released.store(true, Ordering::SeqCst);
    }
}

/// Serves a fresh entry without loading again.
/// [contract:discovery-cache/serves-fresh-entry-without-loading]
pub async fn serves_fresh_entry_without_loading<F: DiscoveryCacheFixture>(fixture: &F) {
    let cache = fixture.discovery_cache();
    let calls = AtomicUsize::new(0);
    let first = cache
        .resolve(ISSUER, counted(&calls, Ok(metadata())))
        .await
        .unwrap();
    let second = cache
        .resolve(ISSUER, counted(&calls, Ok(metadata())))
        .await
        .unwrap();
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "a fresh entry must not load again"
    );
    assert_eq!(*first.metadata, metadata());
    assert_eq!(*second.metadata, metadata());
}

/// Does not keep a failed load, so the next call loads again.
/// [contract:discovery-cache/does-not-keep-failed-load]
pub async fn does_not_keep_failed_load<F: DiscoveryCacheFixture>(fixture: &F) {
    let cache = fixture.discovery_cache();
    let calls = AtomicUsize::new(0);
    let error = cache
        .resolve(ISSUER, counted(&calls, Err(unreachable())))
        .await
        .unwrap_err();
    assert_eq!(error.description(), Some("issuer unreachable"));
    let recovered = cache
        .resolve(ISSUER, counted(&calls, Ok(metadata())))
        .await
        .unwrap();
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "a failed load must not be kept"
    );
    assert_eq!(*recovered.metadata, metadata());
}

/// Gives a caller that overlaps a load on the same issuer that load's
/// metadata, with one load.
/// [contract:discovery-cache/gives-overlapping-caller-loads-metadata]
pub async fn gives_overlapping_caller_the_loads_metadata<F: DiscoveryCacheFixture>(fixture: &F) {
    if !fixture.coalesces_loads() {
        return;
    }
    let cache = fixture.discovery_cache();
    let held = Arc::new(Held::default());
    let (first, second, ()) = futures_util::future::join3(
        cache.resolve(ISSUER, held.load(Ok(metadata()))),
        async {
            held.started().await;
            cache.resolve(ISSUER, held.load(Ok(metadata()))).await
        },
        held.release(),
    )
    .await;
    assert_eq!(
        held.calls.load(Ordering::SeqCst),
        1,
        "callers overlapping one load must share it"
    );
    assert_eq!(*first.unwrap().metadata, metadata());
    assert_eq!(*second.unwrap().metadata, metadata());
}

/// Gives a caller that overlaps a failed load on the same issuer that
/// load's error, with one load, and loads again for a call made after it.
/// [contract:discovery-cache/gives-overlapping-caller-failed-loads]
pub async fn gives_overlapping_caller_the_failed_loads_error<F: DiscoveryCacheFixture>(
    fixture: &F,
) {
    if !fixture.coalesces_loads() {
        return;
    }
    let cache = fixture.discovery_cache();
    let held = Arc::new(Held::default());
    let (first, second, ()) = futures_util::future::join3(
        cache.resolve(ISSUER, held.load(Err(unreachable()))),
        async {
            held.started().await;
            cache.resolve(ISSUER, held.load(Ok(metadata()))).await
        },
        held.release(),
    )
    .await;
    assert_eq!(
        held.calls.load(Ordering::SeqCst),
        1,
        "a caller overlapping a failed load must get its error, not load again"
    );
    for result in [first, second] {
        let error = result.expect_err("every caller overlapping a failed load gets its error");
        assert_eq!(error.code(), ErrorCode::TemporarilyUnavailable);
        assert_eq!(error.description(), Some("issuer unreachable"));
    }

    let calls = AtomicUsize::new(0);
    let later = cache
        .resolve(ISSUER, counted(&calls, Ok(metadata())))
        .await
        .unwrap();
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "a call made after a failed load loads again"
    );
    assert_eq!(*later.metadata, metadata());
}

/// Keeps the shared load for its first caller when a caller that joined it
/// stops waiting: the first caller gets the metadata, a later lookup hits
/// the cache, and the issuer is loaded once. Dropping the follower's future
/// is how a Rust caller stops waiting.
/// [contract:discovery-cache/cancelling-follower-preserves-load]
pub async fn cancelling_a_follower_keeps_the_shared_load<F: DiscoveryCacheFixture>(fixture: &F) {
    if !fixture.coalesces_loads() {
        return;
    }
    let cache = fixture.discovery_cache();
    let held = Arc::new(Held::default());
    let (first, ()) =
        futures_util::future::join(cache.resolve(ISSUER, held.load(Ok(metadata()))), async {
            held.started().await;
            let mut follower = cache.resolve(ISSUER, held.load(Ok(metadata())));
            for _ in 0..REGISTER_TURNS {
                let finished = std::future::poll_fn(|context| {
                    Poll::Ready(follower.as_mut().poll(context).is_ready())
                })
                .await;
                assert!(
                    !finished,
                    "a follower must wait while the shared load is held"
                );
                yield_now().await;
            }
            assert_eq!(
                held.calls.load(Ordering::SeqCst),
                1,
                "the follower must join the held load, not start its own"
            );
            drop(follower);
            held.open();
        })
        .await;
    assert_eq!(
        *first
            .expect("the first caller keeps its load when a follower stops waiting")
            .metadata,
        metadata()
    );
    let calls = AtomicUsize::new(0);
    let later = cache
        .resolve(ISSUER, counted(&calls, Ok(metadata())))
        .await
        .unwrap();
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "a later lookup must hit the cache"
    );
    assert_eq!(*later.metadata, metadata());
    assert_eq!(held.calls.load(Ordering::SeqCst), 1);
}

/// Names what goes unchecked when the fixture says the cache does not
/// coalesce loads: callers overlapping one cold issuer each load, and can
/// get different results.
/// [contract:discovery-cache/loads-not-coalesced-overlapping-callers]
pub async fn loads_not_coalesced<F: DiscoveryCacheFixture>(fixture: &F) {
    if !fixture.coalesces_loads() {
        eprintln!(
            "not covered: loads are not coalesced, so callers overlapping one cold issuer each load and can get different results"
        );
    }
}
