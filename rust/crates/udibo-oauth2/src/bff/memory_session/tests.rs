use crate::error::ServiceError;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

use futures_executor::block_on;
use futures_util::FutureExt;
use serde_json::json;

use super::*;
use crate::bff::with_refresh_lock;
use crate::client::TokenBundle;
use crate::clock::tests::ManualClock;

#[test]
fn session_and_lookup_keys_stay_out_of_debug_output() {
    let store = MemorySessionStore::new();
    let mut data = session("refresh");
    data.user = json!({ "sub": "alice", "sid": "provider-session" })
        .as_object()
        .cloned();
    data.sid = Some("provider-session".into());
    assert!(!format!("{data:?}").contains("provider-session"));
    let key = block_on(store.create(data)).unwrap();
    assert!(!format!("{store:?}").contains(&key));
    let row = block_on(store.read(&key)).unwrap().unwrap();
    assert_eq!(row.sid.unwrap().expose_secret(), "provider-session");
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

fn never_sleep() -> Sleep {
    Arc::new(|_| Box::pin(futures_util::future::pending()))
}

fn clock_sleep(clock: Arc<ManualClock>) -> Sleep {
    Arc::new(move |duration| {
        clock.advance(duration);
        Box::pin(YieldOnce(false))
    })
}

fn session(refresh_token: &str) -> SessionData {
    let mut data = SessionData::new(TokenBundle::new("access"), SystemTime::UNIX_EPOCH);
    data.refresh_token = Some(refresh_token.into());
    data
}

fn stored_token(store: &MemorySessionStore, value: &str) -> Option<String> {
    block_on(store.read(value))
        .unwrap()
        .and_then(|data| data.refresh_token)
        .map(|token| token.expose_secret().to_owned())
}

type Held = Pin<Box<dyn Future<Output = Result<(), ServiceError>> + Send>>;

fn held(
    store: &MemorySessionStore,
    value: &str,
) -> (
    Held,
    oneshot::Sender<()>,
    oneshot::Receiver<Arc<dyn RefreshLease>>,
) {
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let (lease_tx, lease_rx) = oneshot::channel();
    let store = store.clone();
    let value = value.to_owned();
    let future: Held = Box::pin(async move {
        store
            .with_refresh_lock(
                &value,
                Box::new(move |lease| {
                    Box::pin(async move {
                        let _ = lease_tx.send(lease);
                        let _ = release_rx.await;
                    })
                }),
            )
            .await
    });
    (future, release_tx, lease_rx)
}

fn quick(store: &MemorySessionStore, value: &str, ran: Arc<AtomicBool>) -> Held {
    let store = store.clone();
    let value = value.to_owned();
    Box::pin(async move {
        store
            .with_refresh_lock(
                &value,
                Box::new(move |_| {
                    Box::pin(async move {
                        ran.store(true, Ordering::SeqCst);
                    })
                }),
            )
            .await
    })
}

#[test]
fn skips_a_waiter_dropped_while_queued() {
    let store = MemorySessionStore::new();
    let value = block_on(store.create(session("refresh-1"))).unwrap();
    let (mut first, release, _) = held(&store, &value);
    assert!(first.as_mut().now_or_never().is_none());
    let dropped_ran = Arc::new(AtomicBool::new(false));
    let mut dropped = quick(&store, &value, dropped_ran.clone());
    assert!(dropped.as_mut().now_or_never().is_none());
    drop(dropped);
    let next_ran = Arc::new(AtomicBool::new(false));
    let mut next = quick(&store, &value, next_ran.clone());
    assert!(next.as_mut().now_or_never().is_none());
    let _ = release.send(());
    block_on(first).unwrap();
    block_on(next).unwrap();
    assert!(next_ran.load(Ordering::SeqCst));
    assert!(!dropped_ran.load(Ordering::SeqCst));
}

#[test]
fn releases_a_lock_handed_to_a_waiter_dropped_before_it_ran() {
    let store = MemorySessionStore::new();
    let value = block_on(store.create(session("refresh-1"))).unwrap();
    let (mut first, release, _) = held(&store, &value);
    assert!(first.as_mut().now_or_never().is_none());
    let mut handed = quick(&store, &value, Arc::new(AtomicBool::new(false)));
    assert!(handed.as_mut().now_or_never().is_none());
    let _ = release.send(());
    block_on(first).unwrap();
    drop(handed);
    let ran = Arc::new(AtomicBool::new(false));
    let next = quick(&store, &value, ran.clone());
    assert!(
        next.now_or_never().is_some(),
        "a lock handed to a waiter that was dropped before it ran must be released"
    );
    assert!(ran.load(Ordering::SeqCst));
}

#[test]
fn releases_the_lock_when_the_holder_is_dropped_mid_refresh() {
    let store = MemorySessionStore::new();
    let value = block_on(store.create(session("refresh-1"))).unwrap();
    let (mut first, _release, _) = held(&store, &value);
    assert!(first.as_mut().now_or_never().is_none());
    drop(first);
    let ran = Arc::new(AtomicBool::new(false));
    assert!(quick(&store, &value, ran.clone()).now_or_never().is_some());
    assert!(ran.load(Ordering::SeqCst));
}

#[test]
fn survives_a_waiter_dropped_on_another_thread_while_it_is_handed_the_lock() {
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let store = MemorySessionStore::new();
    let worker = store.clone();
    std::thread::spawn(move || {
        let value = block_on(worker.create(session("refresh-1"))).unwrap();
        for round in 0..20_000_u32 {
            let (mut holder, _release, _) = held(&worker, &value);
            assert!(holder.as_mut().now_or_never().is_none());
            let mut waiter = quick(&worker, &value, Arc::new(AtomicBool::new(false)));
            assert!(waiter.as_mut().now_or_never().is_none());
            let barrier = std::sync::Barrier::new(2);
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    barrier.wait();
                    drop(holder);
                });
                scope.spawn(|| {
                    barrier.wait();
                    for _ in 0..round % 400 {
                        std::hint::spin_loop();
                    }
                    drop(waiter);
                });
            });
        }
        let _ = done_tx.send(());
    });
    assert!(
        done_rx.recv_timeout(Duration::from_secs(120)).is_ok(),
        "handing the lock to a waiter dropped mid-send must not deadlock the store"
    );
    let value = block_on(store.create(session("refresh-2"))).unwrap();
    assert!(
        quick(&store, &value, Arc::new(AtomicBool::new(false)))
            .now_or_never()
            .is_some()
    );
}

#[test]
fn builders_keep_the_sessions_shared_with_earlier_clones() {
    let store = MemorySessionStore::new();
    let earlier = store.clone();
    let value = block_on(store.create(session("refresh-1"))).unwrap();
    let configured = store.with_clock(ManualClock::new());
    assert_eq!(stored_token(&earlier, &value).as_deref(), Some("refresh-1"));
    assert_eq!(
        stored_token(&configured, &value).as_deref(),
        Some("refresh-1")
    );
}

#[test]
fn a_lease_refuses_empty_and_redacted_refresh_tokens() {
    let store = MemorySessionStore::new();
    for token in ["", crate::secret::SECRET_PLACEHOLDER] {
        let value = block_on(store.create(session(token))).unwrap();
        let destroyed = block_on(with_refresh_lock(&store, &value, move |lease| async move {
            lease.destroy(token).await
        }))
        .unwrap()
        .unwrap();
        assert!(!destroyed);
        assert!(block_on(store.read(&value)).unwrap().is_some());
    }
}

#[test]
fn fences_a_holder_whose_lease_expired_and_was_taken() {
    let clock = ManualClock::new();
    let store = MemorySessionStore::new()
        .with_clock(clock.clone())
        .with_refresh_lease(Duration::from_secs(30), never_sleep());
    let value = block_on(store.create(session("refresh-1"))).unwrap();
    let (mut stalled, _release, lease) = held(&store, &value);
    assert!(stalled.as_mut().now_or_never().is_none());
    let stale = block_on(lease).unwrap();
    clock.advance(Duration::from_secs(31));
    let written = block_on(with_refresh_lock(&store, &value, |lease| async move {
        lease.update(session("refresh-2")).await
    }))
    .unwrap();
    assert!(written.is_ok(), "a later call must take an expired lock");
    let refused = block_on(stale.update(session("refresh-3")));
    assert_eq!(
        OAuth2Error::from(refused.unwrap_err()).code(),
        ErrorCode::InvalidGrant
    );
    assert!(!block_on(stale.destroy("refresh-2")).unwrap());
    assert_eq!(stored_token(&store, &value).as_deref(), Some("refresh-2"));
}

#[test]
fn a_dropped_stale_holder_leaves_the_new_holders_lock_alone() {
    let clock = ManualClock::new();
    let store = MemorySessionStore::new()
        .with_clock(clock.clone())
        .with_refresh_lease(Duration::from_secs(30), never_sleep());
    let value = block_on(store.create(session("refresh-1"))).unwrap();
    let (mut stale, _stale_release, _) = held(&store, &value);
    assert!(stale.as_mut().now_or_never().is_none());
    clock.advance(Duration::from_secs(31));
    let (mut current, _current_release, _) = held(&store, &value);
    assert!(current.as_mut().now_or_never().is_none());
    drop(stale);
    let mut late = quick(&store, &value, Arc::new(AtomicBool::new(false)));
    assert!(
        late.as_mut().now_or_never().is_none(),
        "a stale holder must not release a lock another call took over"
    );
}

#[test]
fn hands_a_waiter_a_fresh_lease() {
    let clock = ManualClock::new();
    let store = MemorySessionStore::new()
        .with_clock(clock.clone())
        .with_refresh_lease(Duration::from_secs(30), never_sleep());
    let value = block_on(store.create(session("refresh-1"))).unwrap();
    let (mut first, release, _) = held(&store, &value);
    assert!(first.as_mut().now_or_never().is_none());
    let (mut waiter, _waiter_release, lease) = held(&store, &value);
    assert!(waiter.as_mut().now_or_never().is_none());
    clock.advance(Duration::from_secs(20));
    let _ = release.send(());
    block_on(first).unwrap();
    assert!(waiter.as_mut().now_or_never().is_none());
    let lease = block_on(lease).unwrap();
    clock.advance(Duration::from_secs(20));
    assert!(
        block_on(lease.update(session("refresh-2"))).is_ok(),
        "a waiter handed the lock must get a full lease from the hand-off"
    );
}

#[test]
fn renewal_keeps_the_lease_and_never_cancels_the_refresh() {
    let clock = ManualClock::new();
    let store = MemorySessionStore::new()
        .with_clock(clock.clone())
        .with_refresh_lease(Duration::from_secs(30), clock_sleep(clock.clone()));
    let value = block_on(store.create(session("refresh-1"))).unwrap();
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let outcome = Arc::new(Mutex::new(None));
    let recorded = outcome.clone();
    let refreshing = with_refresh_lock(&store, &value, move |lease| async move {
        let _ = release_rx.await;
        let result = lease.update(session("refresh-2")).await;
        *recorded.lock().unwrap() = Some(result.is_ok());
    });
    let mut refreshing = Box::pin(refreshing);
    for _ in 0..6 {
        assert!(refreshing.as_mut().now_or_never().is_none());
    }
    clock.advance(Duration::from_secs(120));
    assert!(refreshing.as_mut().now_or_never().is_none());
    let _ = release_tx.send(());
    block_on(refreshing).unwrap();
    assert_eq!(
        *outcome.lock().unwrap(),
        Some(false),
        "a refresh whose lease lapsed runs to the end, and its fenced write fails"
    );
    assert_eq!(stored_token(&store, &value).as_deref(), Some("refresh-1"));
}

#[test]
fn renewal_keeps_a_lease_current_while_the_refresh_runs() {
    let clock = ManualClock::new();
    let store = MemorySessionStore::new()
        .with_clock(clock.clone())
        .with_refresh_lease(Duration::from_secs(30), clock_sleep(clock.clone()));
    let value = block_on(store.create(session("refresh-1"))).unwrap();
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let mut refreshing = Box::pin(with_refresh_lock(&store, &value, move |lease| async move {
        let _ = release_rx.await;
        lease.update(session("refresh-2")).await
    }));
    for _ in 0..12 {
        assert!(refreshing.as_mut().now_or_never().is_none());
    }
    let _ = release_tx.send(());
    assert!(block_on(refreshing).unwrap().is_ok());
    assert_eq!(stored_token(&store, &value).as_deref(), Some("refresh-2"));
}

#[test]
fn gives_up_waiting_after_the_lock_wait() {
    let clock = ManualClock::new();
    let store = MemorySessionStore::new()
        .with_clock(clock.clone())
        .with_refresh_lock_wait(Duration::from_secs(5), clock_sleep(clock.clone()));
    let value = block_on(store.create(session("refresh-1"))).unwrap();
    let (mut first, _release, _) = held(&store, &value);
    assert!(first.as_mut().now_or_never().is_none());
    let ran = Arc::new(AtomicBool::new(false));
    let error = OAuth2Error::from(block_on(quick(&store, &value, ran.clone())).unwrap_err());
    assert_eq!(error.code(), ErrorCode::TemporarilyUnavailable);
    assert!(!ran.load(Ordering::SeqCst));
}

#[test]
#[should_panic(expected = "the refresh lease must be longer than zero")]
fn refuses_a_zero_lease() {
    let _ = MemorySessionStore::new().with_refresh_lease(Duration::ZERO, never_sleep());
}

#[test]
fn refuses_to_update_a_missing_session() {
    let store = MemorySessionStore::new();
    let error =
        OAuth2Error::from(block_on(store.update("missing", session("refresh-1"))).unwrap_err());
    assert_eq!(error.code(), ErrorCode::InvalidGrant);
    assert_eq!(block_on(store.read("missing")).unwrap(), None);
}

#[test]
fn invalid_sid_criteria_never_match_even_when_the_subject_matches() {
    let mut data = session("refresh");
    data.sub = Some("user".into());
    for sid in ["", crate::secret::SECRET_PLACEHOLDER] {
        let criteria = LogoutCriteria::new(data.sub.clone(), Some(sid.into()));
        data.sid = Some(sid.into());
        assert!(!criteria.matches(&data));
        data.sid = None;
        assert!(!criteria.matches(&data));
    }
}

#[test]
fn destroys_sessions_by_sid_or_by_subject() {
    let store = MemorySessionStore::new();
    let with = |sub: &str, sid: Option<&str>| {
        let mut data = session("refresh");
        data.user = json!({ "sub": sub }).as_object().cloned();
        data.sid = sid.map(Into::into);
        block_on(store.create(data)).unwrap()
    };
    let a1 = with("alice", Some("op-1"));
    let a2 = with("alice", Some("op-2"));
    let bob = with("bob", None);
    let logout = store.backchannel_logout().unwrap();
    let by_sid = LogoutCriteria::new(Some("alice".into()), Some("op-1".into()));
    assert_eq!(block_on(logout.destroy_by_logout(&by_sid)).unwrap(), 1);
    assert_eq!(block_on(store.read(&a1)).unwrap(), None);
    assert!(block_on(store.read(&a2)).unwrap().is_some());
    let by_sub = LogoutCriteria::new(Some("alice".into()), None);
    assert_eq!(block_on(logout.destroy_by_logout(&by_sub)).unwrap(), 1);
    assert!(block_on(store.read(&bob)).unwrap().is_some());
    assert_eq!(
        block_on(logout.destroy_by_logout(&LogoutCriteria::default())).unwrap(),
        0
    );
}

#[test]
fn destroys_sessions_by_the_op_subject_not_the_resolved_user() {
    let store = MemorySessionStore::new();
    let with = |user: &str, sub: Option<&str>, sid: Option<&str>| {
        let mut data = session("refresh");
        data.user = json!({ "sub": user }).as_object().cloned();
        data.sub = sub.map(str::to_owned);
        data.sid = sid.map(Into::into);
        block_on(store.create(data)).unwrap()
    };
    let resolved = with("app-7", Some("op-1"), None);
    let other = with("op-1", Some("op-2"), None);
    let no_sid = with("app-8", Some("op-3"), None);
    let other_sid = with("app-9", Some("op-3"), Some("S2"));
    let legacy = with("op-4", None, None);
    let logout = store.backchannel_logout().unwrap();
    let by_sub = LogoutCriteria::new(Some("op-1".into()), None);
    assert_eq!(block_on(logout.destroy_by_logout(&by_sub)).unwrap(), 1);
    assert_eq!(block_on(store.read(&resolved)).unwrap(), None);
    assert!(block_on(store.read(&other)).unwrap().is_some());
    let sid_and_sub = LogoutCriteria::new(Some("op-3".into()), Some("S1".into()));
    assert_eq!(block_on(logout.destroy_by_logout(&sid_and_sub)).unwrap(), 1);
    assert_eq!(block_on(store.read(&no_sid)).unwrap(), None);
    assert!(block_on(store.read(&other_sid)).unwrap().is_some());
    let sid_only = LogoutCriteria::new(None, Some("S1".into()));
    assert_eq!(block_on(logout.destroy_by_logout(&sid_only)).unwrap(), 0);
    let legacy_sub = LogoutCriteria::new(Some("op-4".into()), None);
    assert_eq!(block_on(logout.destroy_by_logout(&legacy_sub)).unwrap(), 1);
    assert_eq!(block_on(store.read(&legacy)).unwrap(), None);
}

struct Skips;

#[async_trait]
impl RefreshLockStore for Skips {
    async fn with_refresh_lock(&self, _: &str, _: LockedRefresh) -> Result<(), ServiceError> {
        Ok(())
    }
}

struct FailsAfter;

#[async_trait]
impl RefreshLockStore for FailsAfter {
    async fn with_refresh_lock(&self, _: &str, refresh: LockedRefresh) -> Result<(), ServiceError> {
        refresh(Arc::new(MemoryLease {
            inner: MemorySessionStore::new().inner,
            cookie_value: String::new(),
            token: 0,
        }))
        .await;
        Err(OAuth2Error::new(ErrorCode::Server, "release failed").into())
    }
}

#[test]
fn the_helper_refuses_a_store_that_skipped_the_refresh() {
    let error = block_on(with_refresh_lock(&Skips, "v", |_| async { "tokens" })).unwrap_err();
    assert_eq!(error.code(), ErrorCode::Server);
}

#[test]
fn the_helper_keeps_a_finished_refresh_when_the_store_then_fails() {
    assert_eq!(
        block_on(with_refresh_lock(&FailsAfter, "v", |_| async { "tokens" })).unwrap(),
        "tokens"
    );
}
