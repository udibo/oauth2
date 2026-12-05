#![allow(clippy::unwrap_used, reason = "tests fail by panicking")]

use crate::error::ServiceError;
use futures_executor::block_on;

use super::*;

const MINUTE: Duration = Duration::from_secs(60);

#[derive(Debug)]
struct TestClock(Mutex<SystemTime>);

impl TestClock {
    fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new(
            SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000),
        )))
    }

    fn now(&self) -> SystemTime {
        *self.0.lock().unwrap()
    }

    fn advance(&self, by: Duration) {
        *self.0.lock().unwrap() += by;
    }
}

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        TestClock::now(self)
    }
}

fn record(verifier: &str, created_at: SystemTime) -> AuthRequestRecord {
    AuthRequestRecord::new(verifier, created_at)
}

fn storage(clock: &Arc<TestClock>) -> MemoryAuthRequestStorage {
    MemoryAuthRequestStorage::new().with_clock(Arc::clone(clock))
}

fn present(storage: &MemoryAuthRequestStorage, state: &str) -> bool {
    block_on(storage.get(state)).unwrap().is_some()
}

fn set(storage: &MemoryAuthRequestStorage, state: &str, clock: &TestClock) {
    block_on(storage.set(state, record(state, clock.now()))).unwrap();
}

#[test]
fn prunes_records_past_the_ttl_when_a_new_one_is_written() {
    let clock = TestClock::new();
    let storage = storage(&clock);
    set(&storage, "old", &clock);
    clock.advance(10 * MINUTE + Duration::from_millis(1));
    set(&storage, "new", &clock);
    assert!(!present(&storage, "old"));
    assert!(present(&storage, "new"));
}

#[test]
fn keeps_records_still_inside_the_ttl_when_a_new_one_is_written() {
    let clock = TestClock::new();
    let storage = storage(&clock);
    set(&storage, "old", &clock);
    clock.advance(10 * MINUTE);
    set(&storage, "new", &clock);
    assert!(present(&storage, "old"));
}

#[test]
fn honours_a_configured_ttl_and_never_prunes_without_one() {
    let clock = TestClock::new();
    let short = storage(&clock).with_ttl(Some(MINUTE));
    let forever = storage(&clock).with_ttl(None);
    for storage in [&short, &forever] {
        set(storage, "old", &clock);
    }
    clock.advance(365 * 24 * 60 * MINUTE);
    for storage in [&short, &forever] {
        set(storage, "new", &clock);
    }
    assert!(!present(&short, "old"));
    assert!(present(&forever, "old"));
}

#[test]
fn prunes_a_record_rewritten_under_an_existing_state_by_its_newest_write() {
    let clock = TestClock::new();
    let storage = storage(&clock);
    set(&storage, "a", &clock);
    set(&storage, "b", &clock);
    clock.advance(5 * MINUTE);
    set(&storage, "a", &clock);
    clock.advance(6 * MINUTE);
    set(&storage, "c", &clock);
    assert!(!present(&storage, "b"));
    assert!(present(&storage, "a") && present(&storage, "c"));
}

#[test]
fn keeps_at_most_max_entries_evicting_the_oldest_write_first() {
    let clock = TestClock::new();
    let storage = storage(&clock).with_max_entries(NonZeroUsize::new(3));
    for state in ["a", "b", "c", "d", "e"] {
        set(&storage, state, &clock);
    }
    assert_eq!(
        ["a", "b", "c", "d", "e"].map(|state| present(&storage, state)),
        [false, false, true, true, true]
    );
}

#[test]
fn caps_the_store_at_1000_records_by_default() {
    let clock = TestClock::new();
    let storage = storage(&clock);
    for index in 0..1001 {
        set(&storage, &format!("s{index}"), &clock);
    }
    assert!(!present(&storage, "s0"));
    assert!(present(&storage, "s1") && present(&storage, "s1000"));
    assert!(format!("{storage:?}").contains("records: 1000"));
}

#[test]
fn counts_a_rewritten_record_as_the_newest_and_evicts_nothing_for_a_replacement() {
    let clock = TestClock::new();
    let storage = storage(&clock).with_max_entries(NonZeroUsize::new(2));
    set(&storage, "a", &clock);
    set(&storage, "b", &clock);
    set(&storage, "a", &clock);
    assert!(present(&storage, "a") && present(&storage, "b"));
    set(&storage, "c", &clock);
    assert!(!present(&storage, "b"));
    assert!(present(&storage, "a") && present(&storage, "c"));
}

#[test]
fn never_evicts_by_count_without_a_cap() {
    let clock = TestClock::new();
    let storage = storage(&clock).with_max_entries(None);
    for index in 0..1500 {
        set(&storage, &format!("s{index}"), &clock);
    }
    assert!(present(&storage, "s0"));
}

#[test]
fn take_returns_a_record_once_and_removes_it() {
    let clock = TestClock::new();
    let storage = storage(&clock);
    set(&storage, "a", &clock);
    let taken = block_on(storage.take("a")).unwrap().unwrap();
    assert_eq!(taken.code_verifier.expose_secret(), "a");
    assert!(block_on(storage.take("a")).unwrap().is_none());
    set(&storage, "b", &clock);
    block_on(storage.delete("b")).unwrap();
    set(&storage, "c", &clock);
    block_on(storage.clear()).unwrap();
    assert!(!present(&storage, "b") && !present(&storage, "c"));
}

struct GetThenDelete(MemoryAuthRequestStorage);

#[async_trait]
impl AuthRequestStorage for GetThenDelete {
    async fn get(&self, state: &str) -> Result<Option<AuthRequestRecord>, ServiceError> {
        self.0.get(state).await
    }
    async fn set(&self, state: &str, value: AuthRequestRecord) -> Result<(), ServiceError> {
        self.0.set(state, value).await
    }
    async fn delete(&self, state: &str) -> Result<(), ServiceError> {
        self.0.delete(state).await
    }
    async fn clear(&self) -> Result<(), ServiceError> {
        self.0.clear().await
    }
}

#[test]
fn the_default_take_reads_then_deletes() {
    let clock = TestClock::new();
    let storage = Arc::new(GetThenDelete(storage(&clock)));
    block_on(storage.set("a", record("v", clock.now()))).unwrap();
    assert!(block_on(storage.take("a")).unwrap().is_some());
    assert!(block_on(storage.get("a")).unwrap().is_none());
}

#[test]
fn memory_token_and_refresh_storage_round_trip_and_clear() {
    let tokens = Arc::new(MemoryTokenStorage::new());
    assert!(block_on(tokens.get()).unwrap().is_none());
    let mut bundle = TokenBundle::new("access");
    bundle.token_type = TokenType::DPoP;
    block_on(tokens.set(bundle.clone())).unwrap();
    assert_eq!(block_on(tokens.get()).unwrap(), Some(bundle));
    block_on(tokens.clear()).unwrap();
    assert!(block_on(tokens.get()).unwrap().is_none());

    let refresh = Arc::new(MemoryRefreshTokenStorage::new());
    block_on(refresh.set("refresh".into())).unwrap();
    assert_eq!(
        block_on(refresh.get()).unwrap().unwrap().expose_secret(),
        "refresh"
    );
    block_on(refresh.clear()).unwrap();
    assert!(block_on(refresh.get()).unwrap().is_none());
}
