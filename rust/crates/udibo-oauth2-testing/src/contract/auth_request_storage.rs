//! The `auth-request-storage` suite
//! (`conformance/contracts/auth-request-storage.yaml`): an
//! [`AuthRequestStorage`](udibo_oauth2::client::AuthRequestStorage) keeps each
//! sign-in's record until the callback claims it, and hands it to exactly one
//! claimant.

use std::time::{Duration, SystemTime};

use udibo_oauth2::client::{AuthRequestRecord, RecordedMaxAge};

use super::{AuthRequestStorageFixture, CONCURRENT_CALLERS, ClearScope, race};

/// Expands to one test per `auth-request-storage` case, in a module named
/// `auth_request_storage_contract`, against a fresh store from `$fixture`, an
/// [`AuthRequestStorageFixture`](crate::contract::AuthRequestStorageFixture).
/// A second argument, such as `tokio::test`, makes each case an `async fn`
/// under that attribute.
#[macro_export]
macro_rules! run_auth_request_storage_contract_tests {
    ($fixture:ty $(, $attribute:meta)?) => {
        $crate::__contract_suite!(
            auth_request_storage_contract,
            auth_request_storage,
            ($fixture $(, $attribute)?),
            [
                returns_none_for_unknown_state,
                round_trips_every_field_stored,
                returns_recorded_max_age_of_none_as_none,
                keeps_records_under_different_states_independent,
                deletes_one_record_and_leaves_others,
                clears_every_record,
                scoped_clear_leaves_every_in_progress_record,
                scoped_clear_removes_record_past_any_lifetime,
                take_is_atomic,
                take_returns_record_and_removes_it,
                take_returns_none_for_unknown_state,
                take_hands_record_to_exactly_one_concurrent_taker,
                take_hands_each_record_to_its_own_taker,
                take_not_atomic_lets_two_callbacks_redeem_one_state,
                keeps_record_after_writer_closes,
                hands_record_to_exactly_one_of_n_independent_handles,
                independent_handles_not_covered,
            ]
        );
    };
}

/// Now, in whole milliseconds: the precision the TypeScript package and
/// cookie-backed storages keep.
fn now_ms() -> SystemTime {
    let since = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    SystemTime::UNIX_EPOCH + Duration::from_millis(since.as_millis().try_into().unwrap_or(u64::MAX))
}

fn record(code_verifier: &str) -> AuthRequestRecord {
    let mut record = AuthRequestRecord::new(code_verifier, now_ms());
    record.return_to = Some("/dashboard".into());
    record.scope = Some("openid profile".into());
    record.max_age = RecordedMaxAge::Seconds(300);
    record.scope_forwarded = Some(true);
    record.replaces_session = Some("session-1".into());
    record
}

fn verifier(record: Option<AuthRequestRecord>) -> Option<String> {
    record.map(|record| record.code_verifier.expose_secret().to_owned())
}

/// Returns `None` for an unknown state.
/// [contract:auth-request-storage/set-get-delete/returns-null-unknown-state]
pub async fn returns_none_for_unknown_state<F: AuthRequestStorageFixture>(fixture: &F) {
    let store = fixture.auth_request_storage();
    assert!(store.get("no-such-state").await.unwrap().is_none());
}

/// Round-trips every field of a stored record.
/// [contract:auth-request-storage/set-get-delete/round-trips-every-field-stored]
pub async fn round_trips_every_field_stored<F: AuthRequestStorageFixture>(fixture: &F) {
    let store = fixture.auth_request_storage();
    let stored = record("verifier-1");
    store.set("state-1", stored.clone()).await.unwrap();
    assert_eq!(store.get("state-1").await.unwrap(), Some(stored));
}

/// Returns a recorded `max_age` of none as [`RecordedMaxAge::NotRequested`],
/// not as [`RecordedMaxAge::NotRecorded`]: the first records a sign-in that
/// carried no `max_age`, while the second makes the callback fall back to its
/// own pinned `max_age`.
/// [contract:auth-request-storage/set-get-delete/returns-recorded-maxage-null-null]
pub async fn returns_recorded_max_age_of_none_as_none<F: AuthRequestStorageFixture>(fixture: &F) {
    let store = fixture.auth_request_storage();
    let mut stored = record("verifier-1");
    stored.max_age = RecordedMaxAge::NotRequested;
    stored.scope_forwarded = Some(false);
    store.set("state-1", stored.clone()).await.unwrap();
    assert_eq!(store.get("state-1").await.unwrap(), Some(stored));
}

/// Keeps records under different states independent.
/// [contract:auth-request-storage/set-get-delete/keeps-records-under-different-states]
pub async fn keeps_records_under_different_states_independent<F: AuthRequestStorageFixture>(
    fixture: &F,
) {
    let store = fixture.auth_request_storage();
    store.set("state-1", record("verifier-1")).await.unwrap();
    store.set("state-2", record("verifier-2")).await.unwrap();
    assert_eq!(
        verifier(store.get("state-1").await.unwrap()).as_deref(),
        Some("verifier-1")
    );
    assert_eq!(
        verifier(store.get("state-2").await.unwrap()).as_deref(),
        Some("verifier-2")
    );
}

/// Deletes one record and leaves the others.
/// [contract:auth-request-storage/set-get-delete/deletes-record-leaves-others]
pub async fn deletes_one_record_and_leaves_others<F: AuthRequestStorageFixture>(fixture: &F) {
    let store = fixture.auth_request_storage();
    store.set("state-1", record("verifier-1")).await.unwrap();
    store.set("state-2", record("verifier-2")).await.unwrap();
    store.delete("state-1").await.unwrap();
    assert!(store.get("state-1").await.unwrap().is_none());
    assert!(
        store.get("state-2").await.unwrap().is_some(),
        "delete must remove only the named state"
    );
}

/// Clears every record. Passes without running for a
/// [`ClearScope::Scoped`] store.
/// [contract:auth-request-storage/set-get-delete/clears-every-record]
pub async fn clears_every_record<F: AuthRequestStorageFixture>(fixture: &F) {
    if fixture.clear_scope() != ClearScope::All {
        return;
    }
    let store = fixture.auth_request_storage();
    store.set("state-1", record("verifier-1")).await.unwrap();
    store.set("state-2", record("verifier-2")).await.unwrap();
    store.clear().await.unwrap();
    assert!(store.get("state-1").await.unwrap().is_none());
    assert!(store.get("state-2").await.unwrap().is_none());
}

/// A scoped `clear` leaves every record still in progress readable and
/// redeemable. Passes without running for a [`ClearScope::All`] store.
/// [contract:auth-request-storage/set-get-delete/leaves-every-progress-record-place]
pub async fn scoped_clear_leaves_every_in_progress_record<F: AuthRequestStorageFixture>(
    fixture: &F,
) {
    if fixture.clear_scope() != ClearScope::Scoped {
        return;
    }
    let store = fixture.auth_request_storage();
    let first = record("verifier-1");
    let second = record("verifier-2");
    store.set("state-1", first.clone()).await.unwrap();
    store.set("state-2", second.clone()).await.unwrap();
    store.clear().await.unwrap();
    let message =
        "clear on a shared store must not cancel another user's sign-in that is still in progress";
    assert_eq!(
        store.get("state-2").await.unwrap(),
        Some(second),
        "{message}"
    );
    assert_eq!(
        store.take("state-1").await.unwrap(),
        Some(first),
        "{message}"
    );
}

/// A scoped `clear` still removes a record created at the epoch, which is
/// past any lifetime. Passes without running for a [`ClearScope::All`]
/// store.
/// [contract:auth-request-storage/set-get-delete/removes-record-past-any-lifetime]
pub async fn scoped_clear_removes_record_past_any_lifetime<F: AuthRequestStorageFixture>(
    fixture: &F,
) {
    if fixture.clear_scope() != ClearScope::Scoped {
        return;
    }
    let store = fixture.auth_request_storage();
    let mut expired = record("verifier-1");
    expired.created_at = SystemTime::UNIX_EPOCH;
    store.set("expired", expired).await.unwrap();
    store.clear().await.unwrap();
    assert!(
        store.get("expired").await.unwrap().is_none(),
        "a scoped clear must still remove expired records"
    );
}

/// The store overrides `take` with an atomic claim. TypeScript checks the
/// optional method exists; every Rust store has one, so the fixture declares
/// whether its `take` is atomic or the default read-then-delete.
/// [contract:auth-request-storage/take/implemented]
pub async fn take_is_atomic<F: AuthRequestStorageFixture>(fixture: &F) {
    let _ = fixture;
}

/// Returns the record and removes it.
/// [contract:auth-request-storage/take/returns-record-removes]
pub async fn take_returns_record_and_removes_it<F: AuthRequestStorageFixture>(fixture: &F) {
    let store = fixture.auth_request_storage();
    let stored = record("verifier-1");
    store.set("state-1", stored.clone()).await.unwrap();
    assert_eq!(store.take("state-1").await.unwrap(), Some(stored));
    assert!(
        store.get("state-1").await.unwrap().is_none(),
        "a taken record must not be readable again"
    );
    assert!(store.take("state-1").await.unwrap().is_none());
}

/// Returns `None` for an unknown state.
/// [contract:auth-request-storage/take/returns-null-unknown-state]
pub async fn take_returns_none_for_unknown_state<F: AuthRequestStorageFixture>(fixture: &F) {
    let store = fixture.auth_request_storage();
    assert!(store.take("no-such-state").await.unwrap().is_none());
}

/// Hands one record to exactly one of [`CONCURRENT_CALLERS`]
/// concurrent takes. Passes without running when the fixture says `take`
/// is not atomic.
/// [contract:auth-request-storage/take/hands-record-exactly-n-concurrent]
pub async fn take_hands_record_to_exactly_one_concurrent_taker<F: AuthRequestStorageFixture>(
    fixture: &F,
) {
    if !fixture.atomic_take() {
        return;
    }
    let store = fixture.auth_request_storage();
    let stored = record("verifier-1");
    store.set("state-1", stored.clone()).await.unwrap();
    let results = race(|_| store.take("state-1")).await;
    let winners: Vec<AuthRequestRecord> = results
        .into_iter()
        .filter_map(|result| result.unwrap())
        .collect();
    assert_eq!(
        winners,
        [stored],
        "a state is single-use: callbacks racing on it must not each receive the PKCE verifier"
    );
    assert!(store.get("state-1").await.unwrap().is_none());
}

/// Hands each record to its own taker when two states are taken at once.
/// [contract:auth-request-storage/take/hands-each-record-own-taker]
pub async fn take_hands_each_record_to_its_own_taker<F: AuthRequestStorageFixture>(fixture: &F) {
    let store = fixture.auth_request_storage();
    store.set("state-1", record("verifier-1")).await.unwrap();
    store.set("state-2", record("verifier-2")).await.unwrap();
    let (first, second) =
        futures_util::future::join(store.take("state-1"), store.take("state-2")).await;
    assert_eq!(verifier(first.unwrap()).as_deref(), Some("verifier-1"));
    assert_eq!(verifier(second.unwrap()).as_deref(), Some("verifier-2"));
}

/// Names what goes unchecked when the fixture says `take` is not atomic:
/// two callbacks racing on one `state` can both redeem it.
/// [contract:auth-request-storage/take-not-implemented-two-callbacks]
pub async fn take_not_atomic_lets_two_callbacks_redeem_one_state<F: AuthRequestStorageFixture>(
    fixture: &F,
) {
    if !fixture.atomic_take() {
        eprintln!(
            "not covered: take is not atomic, so two callbacks racing on one state can both redeem it"
        );
    }
}

async fn write_through_closed_handle<F: AuthRequestStorageFixture>(
    fixture: &F,
    stored: &AuthRequestRecord,
) -> bool {
    let Some(writer) = fixture.open_handle().await else {
        return false;
    };
    writer.set("state-1", stored.clone()).await.unwrap();
    drop(writer);
    true
}

/// Keeps a record written through one handle after that handle closes, so
/// the worker finishing a sign-in finds what another worker wrote.
/// [contract:auth-request-storage/independent-handles/keeps-record-after-writer-closes]
pub async fn keeps_record_after_writer_closes<F: AuthRequestStorageFixture>(fixture: &F) {
    let stored = record("verifier-1");
    if !write_through_closed_handle(fixture, &stored).await {
        return;
    }
    let reader = fixture.open_handle().await.unwrap();
    assert_eq!(
        reader.get("state-1").await.unwrap(),
        Some(stored),
        "a record must outlive the worker connection that wrote it"
    );
}

/// Hands a record to exactly one of [`CONCURRENT_CALLERS`] independent
/// handles taking it at once, and leaves it gone for a fresh handle.
///
/// Every handle is opened before any take starts, and the takes run as
/// concurrent futures on the case's own executor, so a store whose handles
/// need a runtime such as Tokio's works under `#[tokio::test]`; each handle
/// holds its own connection, so the takes overlap at the backing store.
/// [contract:auth-request-storage/independent-handles/hands-record-exactly-n-handles]
pub async fn hands_record_to_exactly_one_of_n_independent_handles<F: AuthRequestStorageFixture>(
    fixture: &F,
) {
    if !fixture.atomic_take() {
        return;
    }
    let stored = record("verifier-1");
    if !write_through_closed_handle(fixture, &stored).await {
        return;
    }
    let mut handles = Vec::with_capacity(CONCURRENT_CALLERS);
    for _ in 0..CONCURRENT_CALLERS {
        handles.push(fixture.open_handle().await.unwrap());
    }
    let results = race(|caller| handles[caller].take("state-1")).await;
    drop(handles);
    let winners: Vec<AuthRequestRecord> = results
        .into_iter()
        .filter_map(|result| result.unwrap())
        .collect();
    assert_eq!(
        winners,
        [stored],
        "workers with their own connections taking one state at once must not each receive the PKCE verifier"
    );
    let fresh = fixture.open_handle().await.unwrap();
    assert!(
        fresh.get("state-1").await.unwrap().is_none(),
        "a taken record must be gone for every handle"
    );
}

/// Names what goes unchecked when the fixture opens no independent handles:
/// a record's survival and single redemption across workers.
/// [contract:auth-request-storage/independent-handles-not-covered]
pub async fn independent_handles_not_covered<F: AuthRequestStorageFixture>(fixture: &F) {
    if fixture.open_handle().await.is_none() {
        eprintln!(
            "not covered: independent handles, so a record's survival and single redemption across workers is unchecked"
        );
    }
}
