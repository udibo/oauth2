//! The client storage contract suites against the in-memory stores.
#![cfg(feature = "client")]
#![allow(clippy::unwrap_used, reason = "test fixtures fail by panicking")]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use futures_util::lock::Mutex as AsyncMutex;
use udibo_oauth2::client::{
    AuthRequestRecord, AuthRequestStorage, DiscoveryCache, DiscoveryCacheEntry, DiscoveryLoad,
    MemoryAuthRequestStorage, MemoryDiscoveryCache,
};
use udibo_oauth2::error::{OAuth2Error, ServiceError};
use udibo_oauth2::services::async_trait;
use udibo_oauth2_testing::contract::{
    AuthRequestStorageFixture, ClearScope, DiscoveryCacheFixture, Fixture, OpenHandle, block_on,
    discovery_cache, run_auth_request_storage_contract_tests, run_discovery_cache_contract_tests,
};

struct Memory(MemoryAuthRequestStorage);

#[async_trait]
impl Fixture for Memory {
    async fn new() -> Self {
        Self(MemoryAuthRequestStorage::new())
    }
}

impl AuthRequestStorageFixture for Memory {
    fn auth_request_storage(&self) -> &dyn AuthRequestStorage {
        &self.0
    }
}

run_auth_request_storage_contract_tests!(Memory);

/// The memory store with `clear` reported as scoped, which it is not, so the
/// scoped cases are shown to fail a store that clears everything.
struct ClaimsScoped(MemoryAuthRequestStorage);

#[async_trait]
impl Fixture for ClaimsScoped {
    async fn new() -> Self {
        Self(MemoryAuthRequestStorage::new())
    }
}

impl AuthRequestStorageFixture for ClaimsScoped {
    fn auth_request_storage(&self) -> &dyn AuthRequestStorage {
        &self.0
    }

    fn clear_scope(&self) -> ClearScope {
        ClearScope::Scoped
    }
}

#[test]
#[should_panic(expected = "must not cancel another user's sign-in")]
fn the_scoped_clear_case_fails_a_store_that_clears_everything() {
    udibo_oauth2_testing::contract::block_on(async {
        let fixture = <ClaimsScoped as Fixture>::new().await;
        udibo_oauth2_testing::contract::auth_request_storage::scoped_clear_leaves_every_in_progress_record(&fixture).await;
    });
}

mod attribute_form {
    use super::*;

    run_auth_request_storage_contract_tests!(Memory, allow(dead_code));
}

struct MemoryDiscovery(MemoryDiscoveryCache);

#[async_trait]
impl Fixture for MemoryDiscovery {
    async fn new() -> Self {
        Self(MemoryDiscoveryCache::new())
    }
}

impl DiscoveryCacheFixture for MemoryDiscovery {
    fn discovery_cache(&self) -> &dyn DiscoveryCache {
        &self.0
    }
}

run_discovery_cache_contract_tests!(MemoryDiscovery);

/// A cache with no coalescing: each caller that misses runs its own load.
#[derive(Default)]
struct LoadPerCaller(Mutex<HashMap<String, DiscoveryCacheEntry>>);

#[async_trait]
impl DiscoveryCache for LoadPerCaller {
    async fn resolve(
        &self,
        issuer: &str,
        load: DiscoveryLoad<'_>,
    ) -> Result<DiscoveryCacheEntry, OAuth2Error> {
        if let Some(entry) = self.0.lock().unwrap().get(issuer) {
            return Ok(entry.clone());
        }
        let entry = DiscoveryCacheEntry::new(Arc::new(load.await?), None);
        self.0
            .lock()
            .unwrap()
            .insert(issuer.to_owned(), entry.clone());
        Ok(entry)
    }
}

/// A cache whose waiters queue on a lock and run their own load when the
/// one they waited for failed.
#[derive(Default)]
struct RetryingWaiters {
    entries: Mutex<HashMap<String, DiscoveryCacheEntry>>,
    lock: AsyncMutex<()>,
}

#[async_trait]
impl DiscoveryCache for RetryingWaiters {
    async fn resolve(
        &self,
        issuer: &str,
        load: DiscoveryLoad<'_>,
    ) -> Result<DiscoveryCacheEntry, OAuth2Error> {
        let _loading = self.lock.lock().await;
        if let Some(entry) = self.entries.lock().unwrap().get(issuer) {
            return Ok(entry.clone());
        }
        let entry = DiscoveryCacheEntry::new(Arc::new(load.await?), None);
        self.entries
            .lock()
            .unwrap()
            .insert(issuer.to_owned(), entry.clone());
        Ok(entry)
    }
}

struct Wrapped<C>(C);

#[async_trait]
impl<C: DiscoveryCache + Default + 'static> Fixture for Wrapped<C> {
    async fn new() -> Self {
        Self(C::default())
    }
}

impl<C: DiscoveryCache + Default + 'static> DiscoveryCacheFixture for Wrapped<C> {
    fn discovery_cache(&self) -> &dyn DiscoveryCache {
        &self.0
    }
}

#[test]
#[should_panic(expected = "callers overlapping one load must share it")]
fn the_overlap_case_fails_a_cache_that_loads_per_caller() {
    block_on(async {
        let fixture = <Wrapped<LoadPerCaller> as Fixture>::new().await;
        discovery_cache::gives_overlapping_caller_the_loads_metadata(&fixture).await;
    });
}

#[test]
#[should_panic(expected = "a caller overlapping a failed load must get its error, not load again")]
fn the_failed_overlap_case_fails_a_cache_that_loads_per_caller() {
    block_on(async {
        let fixture = <Wrapped<LoadPerCaller> as Fixture>::new().await;
        discovery_cache::gives_overlapping_caller_the_failed_loads_error(&fixture).await;
    });
}

#[test]
#[should_panic(expected = "a caller overlapping a failed load must get its error, not load again")]
fn the_failed_overlap_case_fails_a_cache_whose_waiters_load_again() {
    block_on(async {
        let fixture = <Wrapped<RetryingWaiters> as Fixture>::new().await;
        discovery_cache::gives_overlapping_caller_the_failed_loads_error(&fixture).await;
    });
}

#[test]
#[should_panic(expected = "the follower must join the held load, not start its own")]
fn the_follower_case_fails_a_cache_that_loads_per_caller() {
    block_on(async {
        let fixture = <Wrapped<LoadPerCaller> as Fixture>::new().await;
        discovery_cache::cancelling_a_follower_keeps_the_shared_load(&fixture).await;
    });
}

#[test]
fn the_overlap_case_passes_a_cache_whose_waiters_load_again_after_a_success() {
    block_on(async {
        let fixture = <Wrapped<RetryingWaiters> as Fixture>::new().await;
        discovery_cache::gives_overlapping_caller_the_loads_metadata(&fixture).await;
    });
}

/// A cache that declares it does not coalesce loads runs the other cases.
struct Uncoalesced(LoadPerCaller);

#[async_trait]
impl Fixture for Uncoalesced {
    async fn new() -> Self {
        Self(LoadPerCaller::default())
    }
}

impl DiscoveryCacheFixture for Uncoalesced {
    fn discovery_cache(&self) -> &dyn DiscoveryCache {
        &self.0
    }

    fn coalesces_loads(&self) -> bool {
        false
    }
}

mod uncoalesced {
    use super::*;

    run_discovery_cache_contract_tests!(Uncoalesced);
}

/// Handles that share one backing store, as connections to a database do.
struct SharedHandles(Arc<MemoryAuthRequestStorage>);

#[async_trait]
impl Fixture for SharedHandles {
    async fn new() -> Self {
        Self(Arc::new(MemoryAuthRequestStorage::new()))
    }
}

impl AuthRequestStorageFixture for SharedHandles {
    fn auth_request_storage(&self) -> &dyn AuthRequestStorage {
        &self.0
    }

    fn open_handle(&self) -> OpenHandle<'_> {
        let handle: Box<dyn AuthRequestStorage> = Box::new(Arc::clone(&self.0));
        Box::pin(async move { Some(handle) })
    }
}

mod shared_handles {
    use super::*;

    run_auth_request_storage_contract_tests!(SharedHandles);
}

/// "Handles" that each open a store of their own, so nothing written through
/// one survives into the next.
struct IsolatedHandles(MemoryAuthRequestStorage);

#[async_trait]
impl Fixture for IsolatedHandles {
    async fn new() -> Self {
        Self(MemoryAuthRequestStorage::new())
    }
}

impl AuthRequestStorageFixture for IsolatedHandles {
    fn auth_request_storage(&self) -> &dyn AuthRequestStorage {
        &self.0
    }

    fn open_handle(&self) -> OpenHandle<'_> {
        Box::pin(async {
            Some(Box::new(MemoryAuthRequestStorage::new()) as Box<dyn AuthRequestStorage>)
        })
    }
}

#[test]
#[should_panic(expected = "a record must outlive the worker connection that wrote it")]
fn the_independent_handles_case_fails_handles_that_share_nothing() {
    block_on(async {
        let fixture = <IsolatedHandles as Fixture>::new().await;
        udibo_oauth2_testing::contract::auth_request_storage::keeps_record_after_writer_closes(
            &fixture,
        )
        .await;
    });
}

/// Connections to one shared table whose `take` keeps the read-then-delete
/// default, with a round trip between the read and the delete.
#[derive(Clone, Default)]
struct ReadThenDeleteConnection(Arc<Mutex<HashMap<String, AuthRequestRecord>>>);

#[async_trait]
impl AuthRequestStorage for ReadThenDeleteConnection {
    async fn get(&self, state: &str) -> Result<Option<AuthRequestRecord>, ServiceError> {
        let record = self.0.lock().unwrap().get(state).cloned();
        yield_turn().await;
        Ok(record)
    }

    async fn set(&self, state: &str, value: AuthRequestRecord) -> Result<(), ServiceError> {
        self.0.lock().unwrap().insert(state.to_owned(), value);
        Ok(())
    }

    async fn delete(&self, state: &str) -> Result<(), ServiceError> {
        self.0.lock().unwrap().remove(state);
        Ok(())
    }

    async fn clear(&self) -> Result<(), ServiceError> {
        self.0.lock().unwrap().clear();
        Ok(())
    }
}

async fn yield_turn() {
    let mut yielded = false;
    futures_util::future::poll_fn(|context| {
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

struct ReadThenDelete(ReadThenDeleteConnection);

#[async_trait]
impl Fixture for ReadThenDelete {
    async fn new() -> Self {
        Self(ReadThenDeleteConnection::default())
    }
}

impl AuthRequestStorageFixture for ReadThenDelete {
    fn auth_request_storage(&self) -> &dyn AuthRequestStorage {
        &self.0
    }

    fn open_handle(&self) -> OpenHandle<'_> {
        let handle: Box<dyn AuthRequestStorage> = Box::new(self.0.clone());
        Box::pin(async move { Some(handle) })
    }
}

#[test]
#[should_panic(expected = "must not each receive the PKCE verifier")]
fn the_independent_handles_race_fails_a_read_then_delete_take() {
    block_on(async {
        let fixture = <ReadThenDelete as Fixture>::new().await;
        udibo_oauth2_testing::contract::auth_request_storage::hands_record_to_exactly_one_of_n_independent_handles(&fixture).await;
    });
}
