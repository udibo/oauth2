//! The `session-store` suite against the BFF's memory and encrypted-cookie
//! session stores.
#![cfg(feature = "bff")]
#![allow(
    clippy::unwrap_used,
    reason = "fixtures build their stores from constants and fail the test otherwise"
)]

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};
use udibo_oauth2::error::ServiceError;

use udibo_oauth2::bff::{EncryptedCookieSessionStore, MemorySessionStore, SessionStore};
use udibo_oauth2::client::Sleep;
use udibo_oauth2::clock::Clock;
use udibo_oauth2::services::async_trait;
use udibo_oauth2_testing::contract::{
    Fixture, SessionStoreFixture, run_session_store_contract_tests,
};

const SECRET: &[u8] = b"a-32-byte-or-longer-random-secret!";

#[derive(Debug)]
struct TestClock(Mutex<SystemTime>);

impl TestClock {
    fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new(
            SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000),
        )))
    }

    fn advance(&self, by: Duration) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) += by;
    }
}

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct Memory(Arc<MemorySessionStore>);

#[async_trait]
impl Fixture for Memory {
    async fn new() -> Self {
        Self(Arc::new(MemorySessionStore::new()))
    }
}

impl SessionStoreFixture for Memory {
    fn session_store(&self) -> Arc<dyn SessionStore> {
        self.0.clone()
    }

    fn has_refresh_lock(&self) -> bool {
        true
    }
}

run_session_store_contract_tests!(Memory);

const LEASE: Duration = Duration::from_secs(30);

fn never() -> Sleep {
    Arc::new(|_| Box::pin(futures_util::future::pending()))
}

fn leased(clock: &Arc<TestClock>) -> MemorySessionStore {
    MemorySessionStore::new()
        .with_clock(clock.clone())
        .with_refresh_lease(LEASE, never())
}

struct Leased {
    store: Arc<MemorySessionStore>,
    clock: Arc<TestClock>,
}

#[async_trait]
impl Fixture for Leased {
    async fn new() -> Self {
        let clock = TestClock::new();
        Self {
            store: Arc::new(leased(&clock)),
            clock,
        }
    }
}

#[async_trait]
impl SessionStoreFixture for Leased {
    fn session_store(&self) -> Arc<dyn SessionStore> {
        self.store.clone()
    }

    fn has_refresh_lock(&self) -> bool {
        true
    }

    async fn expire_lock(&self) -> bool {
        self.clock.advance(LEASE + Duration::from_secs(1));
        true
    }

    fn now(&self) -> SystemTime {
        self.clock.now()
    }
}

mod leased {
    use super::*;

    run_session_store_contract_tests!(Leased);
}

struct Cookie {
    store: Arc<EncryptedCookieSessionStore>,
    clock: Arc<TestClock>,
}

#[async_trait]
impl Fixture for Cookie {
    async fn new() -> Self {
        let clock = TestClock::new();
        let store = EncryptedCookieSessionStore::builder(SECRET)
            .key_context("https://app.example")
            .clock(clock.clone())
            .build()
            .unwrap();
        Self {
            store: Arc::new(store),
            clock,
        }
    }
}

#[async_trait]
impl SessionStoreFixture for Cookie {
    fn session_store(&self) -> Arc<dyn SessionStore> {
        self.store.clone()
    }

    fn destroy_clears_read(&self) -> bool {
        false
    }

    async fn bounded_store(&self, max_age: Duration) -> Option<Box<dyn SessionStore>> {
        let store = EncryptedCookieSessionStore::builder(SECRET)
            .max_age(max_age)
            .clock(self.clock.clone())
            .build()
            .unwrap();
        Some(Box::new(store))
    }

    async fn age(&self, duration: Duration) {
        self.clock.advance(duration);
    }

    fn now(&self) -> SystemTime {
        self.clock.now()
    }
}

mod cookie {
    use super::*;

    run_session_store_contract_tests!(Cookie);
}

mod attribute_form {
    use super::*;

    run_session_store_contract_tests!(Memory, allow(dead_code));
}

mod faults {
    use std::collections::HashSet;
    use std::future::Future;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use futures_executor::block_on;
    use udibo_oauth2::bff::{LockedRefresh, RefreshLease, RefreshLockStore, SessionData};
    use udibo_oauth2_testing::contract::session_store as cases;

    use super::*;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Fault {
        NoMutualExclusion,
        LeaseAlwaysCurrent,
        ForgetsRefreshLock,
        AdvertisesUnprovenMaxAge,
        KeepsLockOnDrop,
    }

    struct Faulty {
        inner: Arc<MemorySessionStore>,
        fault: Fault,
        held: Mutex<HashSet<String>>,
    }

    struct AlwaysCurrent {
        inner: Arc<MemorySessionStore>,
        cookie_value: String,
    }

    #[async_trait]
    impl RefreshLease for AlwaysCurrent {
        async fn update(&self, data: SessionData) -> Result<String, ServiceError> {
            self.inner.update(&self.cookie_value, data).await
        }

        async fn destroy(&self, refresh_token: &str) -> Result<bool, ServiceError> {
            let stores = self
                .inner
                .read(&self.cookie_value)
                .await?
                .and_then(|data| data.refresh_token)
                .is_some_and(|token| token.expose_secret() == refresh_token);
            if stores {
                self.inner.destroy(&self.cookie_value).await?;
            }
            Ok(stores)
        }
    }

    #[async_trait]
    impl SessionStore for Faulty {
        async fn create(&self, data: SessionData) -> Result<String, ServiceError> {
            self.inner.create(data).await
        }

        async fn read(&self, cookie_value: &str) -> Result<Option<SessionData>, ServiceError> {
            self.inner.read(cookie_value).await
        }

        async fn update(
            &self,
            cookie_value: &str,
            data: SessionData,
        ) -> Result<String, ServiceError> {
            self.inner.update(cookie_value, data).await
        }

        async fn destroy(&self, cookie_value: &str) -> Result<(), ServiceError> {
            self.inner.destroy(cookie_value).await
        }

        fn max_age(&self) -> Option<Duration> {
            (self.fault == Fault::AdvertisesUnprovenMaxAge).then_some(Duration::from_secs(60))
        }

        fn refresh_lock(&self) -> Option<&dyn RefreshLockStore> {
            match self.fault {
                Fault::ForgetsRefreshLock => None,
                Fault::NoMutualExclusion | Fault::LeaseAlwaysCurrent | Fault::KeepsLockOnDrop => {
                    Some(self)
                }
                Fault::AdvertisesUnprovenMaxAge => self.inner.refresh_lock(),
            }
        }
    }

    #[async_trait]
    impl RefreshLockStore for Faulty {
        async fn with_refresh_lock(
            &self,
            cookie_value: &str,
            refresh: LockedRefresh,
        ) -> Result<(), ServiceError> {
            let lease = Arc::new(AlwaysCurrent {
                inner: self.inner.clone(),
                cookie_value: cookie_value.to_owned(),
            });
            if self.fault == Fault::NoMutualExclusion {
                refresh(lease).await;
                return Ok(());
            }
            if self.fault == Fault::KeepsLockOnDrop {
                let taken = self
                    .held
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(cookie_value.to_owned());
                if !taken {
                    futures_util::future::pending::<()>().await;
                }
                refresh(lease).await;
                self.held
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(cookie_value);
                return Ok(());
            }
            let inner = self.inner.clone();
            inner
                .refresh_lock()
                .unwrap()
                .with_refresh_lock(cookie_value, Box::new(move |_| refresh(lease)))
                .await
        }
    }

    struct Fixture(Arc<Faulty>, bool, Option<Arc<TestClock>>);

    #[async_trait]
    impl udibo_oauth2_testing::contract::Fixture for Fixture {
        async fn new() -> Self {
            unreachable!("fault fixtures are built with a fault")
        }
    }

    #[async_trait]
    impl SessionStoreFixture for Fixture {
        fn session_store(&self) -> Arc<dyn SessionStore> {
            self.0.clone()
        }

        fn has_refresh_lock(&self) -> bool {
            self.1
        }

        async fn expire_lock(&self) -> bool {
            let Some(clock) = &self.2 else {
                return false;
            };
            clock.advance(LEASE + Duration::from_secs(1));
            true
        }
    }

    fn faulty(fault: Fault, inner: MemorySessionStore) -> Arc<Faulty> {
        Arc::new(Faulty {
            inner: Arc::new(inner),
            fault,
            held: Mutex::default(),
        })
    }

    fn with(fault: Fault) -> Fixture {
        Fixture(faulty(fault, MemorySessionStore::new()), true, None)
    }

    fn leased_with(fault: Fault) -> Fixture {
        let clock = TestClock::new();
        Fixture(faulty(fault, leased(&clock)), true, Some(clock))
    }

    fn failure<Fut: Future<Output = ()>>(case: Fut) -> String {
        let Err(payload) = catch_unwind(AssertUnwindSafe(|| block_on(case))) else {
            return String::new();
        };
        payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| {
                payload
                    .downcast_ref::<&str>()
                    .map(|text| (*text).to_owned())
            })
            .unwrap_or_default()
    }

    #[test]
    fn rejects_a_lock_that_lets_two_refreshes_run() {
        let fixture = with(Fault::NoMutualExclusion);
        let message = failure(cases::lock_runs_one_refresh_of_a_session_at_a_time(
            &fixture,
        ));
        assert!(
            message.contains("while the first held the lock"),
            "{message}"
        );
    }

    #[test]
    fn rejects_a_lease_that_outlives_its_call() {
        let fixture = with(Fault::LeaseAlwaysCurrent);
        let message = failure(cases::lease_refuses_once_its_call_finished(&fixture));
        assert!(
            message.contains("whose lock was released wrote"),
            "{message}"
        );
        let message = failure(cases::lease_cannot_act_while_a_later_call_holds_the_lock(
            &fixture,
        ));
        assert!(message.contains("stale lease wrote"), "{message}");
    }

    #[test]
    fn rejects_a_wrapper_that_forgets_the_refresh_lock() {
        let fixture = with(Fault::ForgetsRefreshLock);
        let message = failure(cases::refresh_lock_is_present_when_declared(&fixture));
        assert!(message.contains("must forward the accessor"), "{message}");
    }

    #[test]
    fn rejects_a_store_advertising_a_max_age_it_cannot_prove() {
        let fixture = with(Fault::AdvertisesUnprovenMaxAge);
        let message = failure(cases::never_advertises_a_max_age_it_cannot_prove(&fixture));
        assert!(message.contains("Supply bounded_store"), "{message}");
    }

    #[test]
    fn rejects_a_lease_that_outlives_its_lapsed_lock() {
        let fixture = leased_with(Fault::LeaseAlwaysCurrent);
        let message = failure(
            cases::lease_is_fenced_once_its_lock_expired_and_another_call_took_it(&fixture),
        );
        assert!(message.contains("lapsed and was taken wrote"), "{message}");
    }

    #[test]
    fn rejects_a_lock_kept_by_a_dropped_holder() {
        let fixture = with(Fault::KeepsLockOnDrop);
        let message =
            failure(cases::lock_is_released_when_the_holder_is_dropped_mid_refresh(&fixture));
        assert!(message.contains("dropped mid-refresh"), "{message}");
    }
}
