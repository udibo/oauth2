//! The `session-store` suite (`conformance/contracts/session-store.yaml`): a
//! BFF [`SessionStore`] round-trips sessions, and, when it has a refresh
//! lock, runs one refresh of a session at a time and hands each refresh a
//! lease that acts only while its call holds the lock.
//!
//! The lock cases use one store object, so they prove the lock's behavior,
//! not that separate instances share it: point two stores at one backend in
//! a test of your own for that. They prove a lease stops acting once its
//! call released the lock or another call holds it, and, when the fixture
//! can expire a lock ([`SessionStoreFixture::expire_lock`]), once its lock
//! lapsed and another call took it.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use futures_util::future::{Either, join, select};
use serde_json::{Map, Value, json};
use udibo_oauth2::bff::{RefreshLease, SessionData, SessionStore, with_refresh_lock};
use udibo_oauth2::client::TokenBundle;
use udibo_oauth2::clock::{Clock, SystemClock};
use udibo_oauth2::error::{ErrorCode, OAuth2Error, ServiceError};
use udibo_oauth2::services::async_trait;

use super::Fixture;

/// The bound the max-age cases build a store with.
pub const BOUND: Duration = Duration::from_secs(1);

/// Builds the store under test for the `session-store` suite.
#[async_trait]
pub trait SessionStoreFixture: Fixture {
    /// The store under test. It is shared because a locked refresh runs
    /// on its own task in the BFF, so the cases hand it a `'static` handle.
    fn session_store(&self) -> Arc<dyn SessionStore>;

    /// Whether `read` stops answering a destroyed session. A stateless
    /// store cannot tell a destroyed session from a live one; answer
    /// `false` for it.
    fn destroy_clears_read(&self) -> bool {
        true
    }

    /// Whether the store implements the refresh lock. The suite fails a
    /// store that declares it but answers `None` from
    /// [`SessionStore::refresh_lock`], as a wrapper that forgets to forward
    /// it would.
    fn has_refresh_lock(&self) -> bool {
        false
    }

    /// A store enforcing `max_age`, when the store under test advertises
    /// one. The suite fails a store that advertises a bound without this.
    async fn bounded_store(&self, max_age: Duration) -> Option<Box<dyn SessionStore>> {
        let _ = max_age;
        None
    }

    /// Lets `duration` pass for the bounded store: sleeps by default;
    /// advance the store's clock instead when it has one.
    async fn age(&self, duration: Duration) {
        std::thread::sleep(duration);
    }

    /// Gives a waiting refresh time to (wrongly) start, in the case that
    /// checks it does not. Yields once by default, which suffices for a
    /// store whose lock lives in memory; a store that polls a backend
    /// should sleep about 100 milliseconds on its runtime's timer.
    async fn contend(&self) {
        YieldOnce(false).await;
    }

    /// How long a case waits for a refresh that should run now before it
    /// fails, so a lock that is never released fails the case instead of
    /// hanging it. Yields 100 times by default, which suffices for a store
    /// whose lock lives in memory; a store that polls a backend should sleep
    /// a few seconds on its runtime's timer.
    async fn patience(&self) {
        for _ in 0..100 {
            YieldOnce(false).await;
        }
    }

    /// Makes every refresh lock the store holds lapse, as if its holder
    /// stalled past the lock's lease, and answers `true`; for example by
    /// advancing the store's clock past the lease. Answers `false` by
    /// default, which skips the expiry case: a store whose lock never
    /// expires keeps the default.
    async fn expire_lock(&self) -> bool {
        false
    }

    /// The time the cases stamp sessions with. Defaults to the system clock.
    fn now(&self) -> SystemTime {
        SystemClock.now()
    }
}

struct YieldOnce(bool);

impl Future for YieldOnce {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            Poll::Ready(())
        } else {
            self.0 = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

/// Expands to one test per `session-store` case, in a module named
/// `session_store_contract`, against a fresh store from `$fixture`, a
/// [`SessionStoreFixture`]. The lock cases pass trivially for a store
/// without a refresh lock, and the max-age cases for one that advertises no
/// bound. A second argument, such as `tokio::test`, makes each case an
/// `async fn` under that attribute.
#[macro_export]
macro_rules! run_session_store_contract_tests {
    ($fixture:ty $(, $attribute:meta)?) => {
        $crate::__contract_suite!(
            session_store_contract,
            session_store,
            ($fixture $(, $attribute)?),
            [
                create_answers_a_non_empty_cookie_value,
                read_answers_none_for_an_unknown_cookie_value,
                read_answers_none_for_a_garbage_cookie_value,
                create_and_read_round_trip_the_session,
                read_preserves_created_at,
                update_shows_on_the_next_read,
                destroy_removes_the_session,
                never_advertises_a_max_age_it_cannot_prove,
                refresh_lock_is_present_when_declared,
                lock_runs_one_refresh_of_a_session_at_a_time,
                lock_does_not_hold_up_another_sessions_refresh,
                lock_lets_the_refresh_read_and_update_its_session,
                lock_lets_the_refresh_destroy_its_session,
                lock_runs_a_waiting_refresh_after_the_holder_failed,
                lock_is_released_when_the_refresh_fails,
                lock_skips_a_waiter_dropped_while_queued,
                lock_is_released_by_a_waiter_dropped_after_it_was_handed_the_lock,
                lock_is_released_when_the_holder_is_dropped_mid_refresh,
                lease_writes_the_session_while_the_lock_is_held,
                lease_refuses_once_its_call_finished,
                lease_cannot_act_while_a_later_call_holds_the_lock,
                lease_destroys_only_while_the_session_stores_the_token,
                lease_never_restores_a_destroyed_session,
                lease_is_fenced_once_its_lock_expired_and_another_call_took_it,
                reports_the_max_age_it_was_built_with,
                stops_reading_a_session_older_than_its_max_age,
            ]
        );
    };
}

fn sample<F: SessionStoreFixture>(fixture: &F) -> SessionData {
    let now = fixture.now();
    let mut tokens = TokenBundle::new("access-1");
    tokens.access_token_expires_at = Some(now + Duration::from_secs(60));
    let mut data = SessionData::new(tokens, now);
    data.refresh_token = Some("refresh-1".into());
    data.user = Some(claims(json!({ "sub": "u1" })));
    data
}

fn refreshed<F: SessionStoreFixture>(fixture: &F) -> SessionData {
    let mut data = sample(fixture);
    data.tokens.access_token = "access-2".into();
    data.refresh_token = Some("refresh-2".into());
    data
}

fn claims(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        _ => Map::new(),
    }
}

async fn create<F: SessionStoreFixture>(fixture: &F) -> String {
    fixture
        .session_store()
        .create(sample(fixture))
        .await
        .unwrap()
}

async fn refresh_token(store: &dyn SessionStore, value: &str) -> Option<String> {
    store
        .read(value)
        .await
        .unwrap()
        .and_then(|data| data.refresh_token)
        .map(|token| token.expose_secret().to_owned())
}

fn assert_invalid_grant(result: Result<String, ServiceError>, message: &str) {
    match result.map_err(OAuth2Error::from) {
        Err(error) => assert_eq!(error.code(), ErrorCode::InvalidGrant, "{message}"),
        Ok(_) => panic!("{message}"),
    }
}

/// Create returns a non-empty cookie value.
/// [contract:session-store/create-returns-non-empty-cookie]
pub async fn create_answers_a_non_empty_cookie_value<F: SessionStoreFixture>(fixture: &F) {
    assert!(!create(fixture).await.is_empty());
}

/// Read returns `None` for an unknown cookie value.
/// [contract:session-store/read-returns-null-unknown-cookie]
pub async fn read_answers_none_for_an_unknown_cookie_value<F: SessionStoreFixture>(fixture: &F) {
    assert_eq!(
        fixture
            .session_store()
            .read("no-such-session")
            .await
            .unwrap(),
        None
    );
}

/// Read answers `Ok(None)`, never an error, for random bytes, a truncated
/// value and an empty one, so a garbage cookie cannot produce 500s.
pub async fn read_answers_none_for_a_garbage_cookie_value<F: SessionStoreFixture>(fixture: &F) {
    let store = fixture.session_store();
    let value = create(fixture).await;
    let truncated = value.get(..value.len() / 2).unwrap_or_default().to_owned();
    for garbage in [
        String::new(),
        truncated,
        "%%%not base64%%%".to_owned(),
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
    ] {
        assert_eq!(
            store.read(&garbage).await.ok().flatten(),
            None,
            "a garbage cookie value must read as no session: {garbage:?}"
        );
        assert!(
            store.read(&garbage).await.is_ok(),
            "a garbage cookie value must not be an error: {garbage:?}"
        );
    }
}

/// Create and read round-trip the session data.
/// [contract:session-store/create-read-round-trips-session]
pub async fn create_and_read_round_trip_the_session<F: SessionStoreFixture>(fixture: &F) {
    let original = sample(fixture);
    let store = fixture.session_store();
    let value = store.create(original.clone()).await.unwrap();
    let fetched = store
        .read(&value)
        .await
        .unwrap()
        .expect("read should answer a created session");
    assert_eq!(fetched.tokens.access_token, original.tokens.access_token);
    assert_eq!(fetched.refresh_token, original.refresh_token);
    assert_eq!(fetched.user, original.user);
}

/// Preserves `created_at`, which carries the session's absolute age.
/// [contract:session-store/preserves-createdat-which-carries-sessions]
pub async fn read_preserves_created_at<F: SessionStoreFixture>(fixture: &F) {
    let original = sample(fixture);
    let store = fixture.session_store();
    let value = store.create(original.clone()).await.unwrap();
    let fetched = store.read(&value).await.unwrap().unwrap();
    let millis = |time: SystemTime| {
        time.duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_millis()
    };
    assert_eq!(
        millis(fetched.created_at),
        millis(original.created_at),
        "a store that drops created_at opts its sessions out of the BFF's \
         session age, so they never age out"
    );
}

/// Update reflects changes on the next read.
/// [contract:session-store/update-reflects-changes-subsequent-read]
pub async fn update_shows_on_the_next_read<F: SessionStoreFixture>(fixture: &F) {
    let store = fixture.session_store();
    let value = create(fixture).await;
    let mut updated = sample(fixture);
    updated.user = Some(claims(json!({ "sub": "u1", "role": "admin" })));
    let next = store.update(&value, updated).await.unwrap();
    let fetched = store.read(&next).await.unwrap().unwrap();
    assert_eq!(
        fetched.user,
        Some(claims(json!({ "sub": "u1", "role": "admin" })))
    );
}

/// Destroy removes the session.
/// [contract:session-store/destroy-removes-session]
pub async fn destroy_removes_the_session<F: SessionStoreFixture>(fixture: &F) {
    if !fixture.destroy_clears_read() {
        return;
    }
    let store = fixture.session_store();
    let value = create(fixture).await;
    store.destroy(&value).await.unwrap();
    assert_eq!(store.read(&value).await.unwrap(), None);
}

/// Never advertises a max age without proving it enforces one.
/// [contract:session-store/never-advertises-max-age-without]
pub async fn never_advertises_a_max_age_it_cannot_prove<F: SessionStoreFixture>(fixture: &F) {
    if let Some(advertised) = fixture.session_store().max_age() {
        assert!(
            fixture.bounded_store(BOUND).await.is_some(),
            "this store advertises a max age of {advertised:?}, which the BFF \
             trusts when it refuses a session cookie that would expire before \
             the session does. Supply bounded_store so the contract can prove \
             the bound is real."
        );
    }
}

/// A store that declares a refresh lock answers it from `refresh_lock()`.
pub async fn refresh_lock_is_present_when_declared<F: SessionStoreFixture>(fixture: &F) {
    if fixture.has_refresh_lock() {
        assert!(
            fixture.session_store().refresh_lock().is_some(),
            "the fixture declares a refresh lock but the store answers None \
             from refresh_lock(), so the BFF would refresh without one; a \
             wrapper must forward the accessor"
        );
    }
}

fn locking<F: SessionStoreFixture>(fixture: &F) -> Option<Arc<dyn SessionStore>> {
    let store = fixture.session_store();
    store.refresh_lock()?;
    Some(store)
}

type Order = Arc<Mutex<Vec<&'static str>>>;

fn push(order: &Order, step: &'static str) {
    order
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(step);
}

fn steps(order: &Order) -> Vec<&'static str> {
    order.lock().unwrap_or_else(PoisonError::into_inner).clone()
}

/// Runs one refresh of a session at a time.
/// [contract:session-store/withrefreshlock-runs-refresh-session-time]
pub async fn lock_runs_one_refresh_of_a_session_at_a_time<F: SessionStoreFixture>(fixture: &F) {
    let Some(store) = locking(fixture) else {
        return;
    };
    let lock = store.refresh_lock().unwrap();
    let value = create(fixture).await;
    let order: Order = Order::default();
    let (started_tx, started_rx) = futures_channel::oneshot::channel::<()>();
    let (release_tx, release_rx) = futures_channel::oneshot::channel::<()>();
    let first_order = order.clone();
    let mut first = Box::pin(with_refresh_lock(lock, &value, move |_| async move {
        push(&first_order, "first started");
        let _ = started_tx.send(());
        let _ = release_rx.await;
        push(&first_order, "first settled");
        "first"
    }));
    if let Either::Left((result, _)) = select(first.as_mut(), started_rx).await {
        panic!("the first refresh finished before it was released: {result:?}");
    }
    let second_order = order.clone();
    let mut second = Box::pin(with_refresh_lock(lock, &value, move |_| async move {
        push(&second_order, "second started");
        "second"
    }));
    if let Either::Left((result, _)) = select(second.as_mut(), Box::pin(fixture.contend())).await {
        panic!("the second refresh finished while the first held the lock: {result:?}");
    }
    assert_eq!(
        steps(&order),
        ["first started"],
        "a second refresh of one session started while the first still held \
         the lock, so both would spend the same refresh token"
    );
    let _ = release_tx.send(());
    let (first, second) = join(first, second).await;
    assert_eq!((first.unwrap(), second.unwrap()), ("first", "second"));
    assert_eq!(
        steps(&order),
        ["first started", "first settled", "second started"]
    );
}

/// Does not hold up another session's refresh.
/// [contract:session-store/withrefreshlock-does-not-hold-up]
pub async fn lock_does_not_hold_up_another_sessions_refresh<F: SessionStoreFixture>(fixture: &F) {
    let Some(store) = locking(fixture) else {
        return;
    };
    let lock = store.refresh_lock().unwrap();
    let held = create(fixture).await;
    let other = create(fixture).await;
    let (started_tx, started_rx) = futures_channel::oneshot::channel::<()>();
    let (release_tx, release_rx) = futures_channel::oneshot::channel::<()>();
    let mut holding = Box::pin(with_refresh_lock(lock, &held, move |_| async move {
        let _ = started_tx.send(());
        let _ = release_rx.await;
    }));
    if let Either::Left(_) = select(holding.as_mut(), started_rx).await {
        panic!("the held refresh finished before it was released");
    }

    let answer = match select(
        Box::pin(with_refresh_lock(lock, &other, |_| async { "other" })),
        holding.as_mut(),
    )
    .await
    {
        Either::Left((answer, _)) => answer.unwrap(),
        Either::Right(_) => panic!("the held refresh finished before it was released"),
    };
    assert_eq!(
        answer, "other",
        "a refresh of one session waited on another session's lock"
    );
    let _ = release_tx.send(());
    holding.await.unwrap();
}

/// Lets the refresh read and update the session it locks.
/// [contract:session-store/withrefreshlock-lets-refresh-read-update]
pub async fn lock_lets_the_refresh_read_and_update_its_session<F: SessionStoreFixture>(
    fixture: &F,
) {
    let Some(store) = locking(fixture) else {
        return;
    };
    let value = create(fixture).await;
    let updated = refreshed(fixture);
    let fetched = {
        let lock = store.refresh_lock().unwrap();
        let next = fixture.session_store();
        let target = value.clone();
        with_refresh_lock(lock, &value, move |_| async move {
            let next_value = next.update(&target, updated).await.unwrap();
            next.read(&next_value).await.unwrap()
        })
        .await
        .unwrap()
    };
    let fetched = fetched.expect(
        "read or update inside the lock must see the session: the BFF reads \
         and writes the session while it holds the lock",
    );
    assert_eq!(fetched.tokens.access_token.expose_secret(), "access-2");
    assert_eq!(
        fetched
            .refresh_token
            .map(|token| token.expose_secret().to_owned()),
        Some("refresh-2".to_owned())
    );
}

/// Lets the refresh destroy the session it locks.
/// [contract:session-store/withrefreshlock-lets-refresh-destroy-session]
pub async fn lock_lets_the_refresh_destroy_its_session<F: SessionStoreFixture>(fixture: &F) {
    let Some(store) = locking(fixture) else {
        return;
    };
    let value = create(fixture).await;
    let shared = fixture.session_store();
    let target = value.clone();
    with_refresh_lock(store.refresh_lock().unwrap(), &value, move |_| async move {
        shared.destroy(&target).await.unwrap();
    })
    .await
    .unwrap();
    assert_eq!(store.read(&value).await.unwrap(), None);
}

/// Runs a refresh that was waiting when the holder failed.
/// [contract:session-store/withrefreshlock-runs-refresh-was-waiting]
pub async fn lock_runs_a_waiting_refresh_after_the_holder_failed<F: SessionStoreFixture>(
    fixture: &F,
) {
    let Some(store) = locking(fixture) else {
        return;
    };
    let lock = store.refresh_lock().unwrap();
    let value = create(fixture).await;
    let (release_tx, release_rx) = futures_channel::oneshot::channel::<()>();
    let first = with_refresh_lock(lock, &value, move |_| async move {
        let _ = release_rx.await;
        Err::<&str, &str>("token endpoint unreachable")
    });
    let waiting = with_refresh_lock(lock, &value, |_| async { Ok::<&str, &str>("waiting") });
    let _ = release_tx.send(());
    let (first, waiting) = join(first, waiting).await;
    assert_eq!(first.unwrap(), Err("token endpoint unreachable"));
    assert_eq!(
        waiting.unwrap(),
        Ok("waiting"),
        "a refresh queued behind one that failed must run, not inherit its error"
    );
}

/// Releases the lock when the refresh fails.
/// [contract:session-store/withrefreshlock-releases-lock-refresh-throws]
pub async fn lock_is_released_when_the_refresh_fails<F: SessionStoreFixture>(fixture: &F) {
    let Some(store) = locking(fixture) else {
        return;
    };
    let lock = store.refresh_lock().unwrap();
    let value = create(fixture).await;
    let failed = with_refresh_lock(lock, &value, |_| async {
        Err::<(), &str>("token endpoint unreachable")
    })
    .await
    .unwrap();
    assert_eq!(failed, Err("token endpoint unreachable"));
    assert_eq!(
        with_refresh_lock(lock, &value, |_| async { "next" })
            .await
            .unwrap(),
        "next",
        "a refresh that failed kept the lock, so the session can never refresh again"
    );
}

async fn settles<F, Fut>(fixture: &F, future: Fut, message: &str) -> Fut::Output
where
    F: SessionStoreFixture,
    Fut: Future,
{
    match select(Box::pin(future), Box::pin(fixture.patience())).await {
        Either::Left((output, _)) => output,
        Either::Right(_) => panic!("{message}"),
    }
}

async fn queue<Fut: Future + Unpin, F: SessionStoreFixture>(fixture: &F, waiter: &mut Fut) {
    if let Either::Left(_) = select(waiter, Box::pin(fixture.contend())).await {
        panic!("a refresh ran while another call held the session's lock");
    }
}

/// Hands the lock past a waiting refresh whose request was dropped while it
/// waited. Rust-only: a dropped future is Rust's cancelled request.
pub async fn lock_skips_a_waiter_dropped_while_queued<F: SessionStoreFixture>(fixture: &F) {
    let Some(store) = locking(fixture) else {
        return;
    };
    let lock = store.refresh_lock().unwrap();
    let value = create(fixture).await;
    let (started_tx, started_rx) = futures_channel::oneshot::channel::<()>();
    let (release_tx, release_rx) = futures_channel::oneshot::channel::<()>();
    let mut first = Box::pin(with_refresh_lock(lock, &value, move |_| async move {
        let _ = started_tx.send(());
        let _ = release_rx.await;
    }));
    if let Either::Left(_) = select(first.as_mut(), started_rx).await {
        panic!("the first refresh finished before it was released");
    }
    let mut dropped = Box::pin(with_refresh_lock(lock, &value, |_| async { "dropped" }));
    queue(fixture, &mut dropped).await;
    drop(dropped);
    let _ = release_tx.send(());
    first.await.unwrap();
    let next = settles(
        fixture,
        with_refresh_lock(lock, &value, |_| async { "next" }),
        "the lock went to a request dropped while it waited and was never \
         released, so the session can never refresh again",
    )
    .await;
    assert_eq!(next.unwrap(), "next");
}

/// Releases a lock handed to a waiting refresh whose request was dropped
/// before it ran. Rust-only.
pub async fn lock_is_released_by_a_waiter_dropped_after_it_was_handed_the_lock<
    F: SessionStoreFixture,
>(
    fixture: &F,
) {
    let Some(store) = locking(fixture) else {
        return;
    };
    let lock = store.refresh_lock().unwrap();
    let value = create(fixture).await;
    let (started_tx, started_rx) = futures_channel::oneshot::channel::<()>();
    let (release_tx, release_rx) = futures_channel::oneshot::channel::<()>();
    let mut first = Box::pin(with_refresh_lock(lock, &value, move |_| async move {
        let _ = started_tx.send(());
        let _ = release_rx.await;
    }));
    if let Either::Left(_) = select(first.as_mut(), started_rx).await {
        panic!("the first refresh finished before it was released");
    }
    let mut handed = Box::pin(with_refresh_lock(lock, &value, |_| async { "handed" }));
    queue(fixture, &mut handed).await;
    let _ = release_tx.send(());
    first.await.unwrap();
    drop(handed);
    let next = settles(
        fixture,
        with_refresh_lock(lock, &value, |_| async { "next" }),
        "a lock handed to a request dropped before it ran was never released, \
         so the session can never refresh again",
    )
    .await;
    assert_eq!(next.unwrap(), "next");
}

/// Releases the lock when the request holding it is dropped mid-refresh.
/// Rust-only.
pub async fn lock_is_released_when_the_holder_is_dropped_mid_refresh<F: SessionStoreFixture>(
    fixture: &F,
) {
    let Some(store) = locking(fixture) else {
        return;
    };
    let lock = store.refresh_lock().unwrap();
    let value = create(fixture).await;
    let (started_tx, started_rx) = futures_channel::oneshot::channel::<()>();
    let mut holder = Box::pin(with_refresh_lock(lock, &value, move |_| async move {
        let _ = started_tx.send(());
        futures_util::future::pending::<()>().await;
    }));
    if let Either::Left(_) = select(holder.as_mut(), started_rx).await {
        panic!("the holder's refresh finished before it was dropped");
    }
    drop(holder);
    let next = settles(
        fixture,
        with_refresh_lock(lock, &value, |_| async { "next" }),
        "a lock whose holder was dropped mid-refresh was never released, so \
         one cancelled request stops the session from ever refreshing again",
    )
    .await;
    assert_eq!(next.unwrap(), "next");
}

async fn lease_of(store: &dyn SessionStore, value: &str) -> Arc<dyn RefreshLease> {
    with_refresh_lock(store.refresh_lock().unwrap(), value, |lease| async move {
        lease
    })
    .await
    .unwrap()
}

/// Passes a lease that writes the session while the lock is held.
/// [contract:session-store/withrefreshlock-passes-lease-writes-session]
pub async fn lease_writes_the_session_while_the_lock_is_held<F: SessionStoreFixture>(fixture: &F) {
    let Some(store) = locking(fixture) else {
        return;
    };
    let value = create(fixture).await;
    let data = refreshed(fixture);
    let next = with_refresh_lock(store.refresh_lock().unwrap(), &value, |lease| async move {
        lease.update(data).await
    })
    .await
    .unwrap()
    .expect("a lease's update must write while its call holds the lock");
    assert_eq!(
        refresh_token(&*store, &next).await.as_deref(),
        Some("refresh-2")
    );
}

/// A lease refuses to write or destroy once its call has finished.
/// [contract:session-store/withrefreshlocks-lease-refuses-write-or]
pub async fn lease_refuses_once_its_call_finished<F: SessionStoreFixture>(fixture: &F) {
    let Some(store) = locking(fixture) else {
        return;
    };
    let value = create(fixture).await;
    let former = lease_of(&*store, &value).await;
    assert_invalid_grant(
        former.update(refreshed(fixture)).await,
        "a holder whose lock was released wrote the session, so a holder that \
         stalled past its lock would overwrite the next holder's refresh",
    );
    assert!(
        !former.destroy("refresh-1").await.unwrap(),
        "a holder whose lock was released destroyed the session"
    );
    assert_eq!(
        refresh_token(&*store, &value).await.as_deref(),
        Some("refresh-1")
    );
}

/// A lease cannot act while a later call holds the lock.
/// [contract:session-store/withrefreshlocks-lease-cannot-act-later]
pub async fn lease_cannot_act_while_a_later_call_holds_the_lock<F: SessionStoreFixture>(
    fixture: &F,
) {
    let Some(store) = locking(fixture) else {
        return;
    };
    let value = create(fixture).await;
    let former = lease_of(&*store, &value).await;
    let (holding_tx, holding_rx) = futures_channel::oneshot::channel::<()>();
    let (release_tx, release_rx) = futures_channel::oneshot::channel::<()>();
    let data = refreshed(fixture);
    let mut holder = Box::pin(with_refresh_lock(
        store.refresh_lock().unwrap(),
        &value,
        move |lease| async move {
            let _ = holding_tx.send(());
            let _ = release_rx.await;
            lease.update(data).await
        },
    ));
    if let Either::Left(_) = select(holder.as_mut(), holding_rx).await {
        panic!("the second call finished before it was released");
    }
    assert_invalid_grant(
        former.update(sample(fixture)).await,
        "a stale lease wrote while a later call held the lock",
    );
    assert!(
        !former.destroy("refresh-1").await.unwrap(),
        "a stale lease destroyed the session"
    );
    let _ = release_tx.send(());
    holder.await.unwrap().unwrap();
    assert_eq!(
        refresh_token(&*store, &value).await.as_deref(),
        Some("refresh-2"),
        "the current holder's write must stand"
    );
}

/// A lease destroys the session only while it stores the given refresh
/// token.
/// [contract:session-store/withrefreshlocks-lease-destroys-session-only]
pub async fn lease_destroys_only_while_the_session_stores_the_token<F: SessionStoreFixture>(
    fixture: &F,
) {
    let Some(store) = locking(fixture) else {
        return;
    };
    let value = create(fixture).await;
    let shared = fixture.session_store();
    let target = value.clone();
    let results = with_refresh_lock(
        store.refresh_lock().unwrap(),
        &value,
        move |lease| async move {
            let stale = lease.destroy("refresh-0").await.unwrap();
            let still_there = shared.read(&target).await.unwrap().is_some();
            let current = lease.destroy("refresh-1").await.unwrap();
            (stale, still_there, current)
        },
    )
    .await
    .unwrap();
    assert_eq!(
        results,
        (false, true, true),
        "a destroy for a refresh token the session no longer stores would end \
         a session a peer has just refreshed"
    );
    assert_eq!(store.read(&value).await.unwrap(), None);
}

/// A lease never restores a destroyed session.
/// [contract:session-store/withrefreshlocks-lease-never-restores-destroyed]
pub async fn lease_never_restores_a_destroyed_session<F: SessionStoreFixture>(fixture: &F) {
    let Some(store) = locking(fixture) else {
        return;
    };
    let value = create(fixture).await;
    let shared = fixture.session_store();
    let target = value.clone();
    let data = refreshed(fixture);
    let result = with_refresh_lock(
        store.refresh_lock().unwrap(),
        &value,
        move |lease| async move {
            shared.destroy(&target).await.unwrap();
            lease.update(data).await
        },
    )
    .await
    .unwrap();
    assert_invalid_grant(result, "a lease's update restored a destroyed session");
    assert_eq!(store.read(&value).await.unwrap(), None);
}

/// A lease refuses to act once its lock lapsed and another call took it,
/// when the fixture can expire a lock. Rust-only.
pub async fn lease_is_fenced_once_its_lock_expired_and_another_call_took_it<
    F: SessionStoreFixture,
>(
    fixture: &F,
) {
    let Some(store) = locking(fixture) else {
        return;
    };
    let lock = store.refresh_lock().unwrap();
    let value = create(fixture).await;
    let (lease_tx, lease_rx) = futures_channel::oneshot::channel();
    let (release_tx, release_rx) = futures_channel::oneshot::channel::<()>();
    let mut stalled = Box::pin(with_refresh_lock(lock, &value, move |lease| async move {
        let _ = lease_tx.send(lease);
        let _ = release_rx.await;
    }));
    let stale = match select(stalled.as_mut(), lease_rx).await {
        Either::Left(_) => panic!("the stalled refresh finished before it was released"),
        Either::Right((lease, _)) => lease.unwrap(),
    };
    if !fixture.expire_lock().await {
        let _ = release_tx.send(());
        stalled.await.unwrap();
        return;
    }
    let data = refreshed(fixture);
    let taken = settles(
        fixture,
        with_refresh_lock(
            lock,
            &value,
            |lease| async move { lease.update(data).await },
        ),
        "a refresh waited on a lock whose lease had lapsed, so one stalled \
         instance holds up the session's refreshes forever",
    )
    .await
    .unwrap();
    taken.expect("the call that took the lapsed lock must write the session");
    assert_invalid_grant(
        stale.update(sample(fixture)).await,
        "a lease whose lock lapsed and was taken wrote the session, \
         overwriting the new holder's refresh",
    );
    assert!(
        !stale.destroy("refresh-2").await.unwrap(),
        "a lease whose lock lapsed and was taken destroyed the session"
    );
    let _ = release_tx.send(());
    stalled.await.unwrap();
    assert_eq!(
        refresh_token(&*store, &value).await.as_deref(),
        Some("refresh-2"),
        "the new holder's write must stand"
    );
}

/// Reports the max age it was built with, so a BFF can outlive it.
/// [contract:session-store/reports-max-age-was-built]
pub async fn reports_the_max_age_it_was_built_with<F: SessionStoreFixture>(fixture: &F) {
    if let Some(bounded) = fixture.bounded_store(BOUND).await {
        assert_eq!(
            bounded.max_age(),
            Some(BOUND),
            "a store that hides its bound gets no divergence check from the BFF"
        );
    }
}

/// Stops reading a session older than the max age it enforces.
/// [contract:session-store/stops-reading-session-older-than]
pub async fn stops_reading_a_session_older_than_its_max_age<F: SessionStoreFixture>(fixture: &F) {
    let Some(bounded) = fixture.bounded_store(BOUND).await else {
        return;
    };
    let value = bounded.create(sample(fixture)).await.unwrap();
    assert!(
        bounded.read(&value).await.unwrap().is_some(),
        "a session created moments ago must still read"
    );
    fixture.age(BOUND + Duration::from_millis(500)).await;
    assert_eq!(
        bounded.read(&value).await.unwrap(),
        None,
        "a session past the store's own bound must stop reading, or a \
         captured cookie outlives the window the bound promises"
    );
}
