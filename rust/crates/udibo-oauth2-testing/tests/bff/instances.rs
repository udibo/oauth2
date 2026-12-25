//! `describe("refresh across instances sharing a session store")`. Each
//! request runs on its own thread, and each refresh on the thread
//! [`thread_spawn`] gives it, so a hook that blocks stands for an instance
//! that stalled there. [`FakeTime`] drives the store's lease clock and
//! timers; the BFF and the authorization server keep the real clock, which
//! only the store's leases need to differ from.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use http::StatusCode;
use http::header::SET_COOKIE;
use udibo_oauth2::Response;
use udibo_oauth2::authorization::grants::{OnTokenReuse, RefreshTokenGrant, TokenReuseEvent};
use udibo_oauth2::bff::{
    BackchannelLogoutStore, Bff, LockedRefresh, MemoryAuthRequestStorageFactory,
    MemorySessionStore, RefreshLockStore, SessionData, SessionStore,
};
use udibo_oauth2::client::{
    AuthorizationServerEndpoints, DirectClient, DirectClientOptions, Sleep,
};
use udibo_oauth2::clock::Clock;
use udibo_oauth2::error::{ErrorCode, OAuth2Error, ServiceError};
use udibo_oauth2::services::{TokenStore, async_trait};
use udibo_oauth2::transport::{HttpClient, HttpError, HttpLimits};

use crate::{
    AUTHORIZE_URL, App, CLIENT_ID, CLIENT_SECRET, Context, Embedded, Fixture, REDIRECT_URI, Req,
    SESSION, TOKEN_URL, TestApp, bearer_user, fixture_with_refresh, insecure_cookie, json, run,
    set_cookies, thread_spawn,
};

/// A point that, once set, stays set; threads wait on it blocking, tasks
/// with [`Latch::reached`].
#[derive(Default)]
pub(crate) struct Latch {
    set: Mutex<bool>,
    changed: Condvar,
    wakers: Mutex<Vec<Waker>>,
}

impl Latch {
    pub(crate) fn set(&self) {
        *self.set.lock().unwrap_or_else(PoisonError::into_inner) = true;
        self.changed.notify_all();
        let wakers =
            std::mem::take(&mut *self.wakers.lock().unwrap_or_else(PoisonError::into_inner));
        wakers.into_iter().for_each(Waker::wake);
    }

    fn reached(self: &Arc<Self>) -> Reached {
        Reached(self.clone())
    }

    fn reset(&self) {
        *self.set.lock().unwrap_or_else(PoisonError::into_inner) = false;
    }

    pub(crate) fn wait(&self) {
        let mut set = self.set.lock().unwrap_or_else(PoisonError::into_inner);
        while !*set {
            set = self
                .changed
                .wait(set)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

struct Reached(Arc<Latch>);

impl Future for Reached {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<()> {
        let mut wakers = self.0.wakers.lock().unwrap_or_else(PoisonError::into_inner);
        if *self.0.set.lock().unwrap_or_else(PoisonError::into_inner) {
            return Poll::Ready(());
        }
        wakers.push(cx.waker().clone());
        Poll::Pending
    }
}

/// A point a refresh stops at, without blocking its thread, until the test
/// lets it through.
#[derive(Default)]
struct Barrier {
    reached: Latch,
    opened: Arc<Latch>,
}

type Hook = Arc<dyn Fn() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

fn noop() -> Hook {
    Arc::new(|| Box::pin(async {}))
}

fn after_latch(latch: &Arc<Latch>) -> Hook {
    let latch = latch.clone();
    Arc::new(move || Box::pin(latch.reached()))
}

/// The shared fixture: a server whose refresh grant records token reuse.
struct World {
    fixture: Fixture,
    reuse: Arc<AtomicUsize>,
    exchanges: Arc<AtomicUsize>,
}

pub(crate) struct CountReuse(pub(crate) Arc<AtomicUsize>);

#[async_trait]
impl OnTokenReuse<TestApp, Context> for CountReuse {
    async fn on_token_reuse(
        &self,
        _event: &TokenReuseEvent<TestApp>,
        _context: &Context,
    ) -> Result<(), ServiceError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

fn world(access_token_lifetime: Duration, replay_grace: Option<Duration>) -> World {
    let reuse = Arc::new(AtomicUsize::new(0));
    let mut grant = RefreshTokenGrant::new().on_token_reuse(CountReuse(reuse.clone()));
    if let Some(grace) = replay_grace {
        grant = grant.with_replay_grace(grace);
    }
    World {
        fixture: fixture_with_refresh(access_token_lifetime, grant),
        reuse,
        exchanges: Arc::new(AtomicUsize::new(0)),
    }
}

/// The embedded server, with hooks around each refresh-token request.
struct Hooked {
    inner: Arc<Embedded>,
    exchanges: Arc<AtomicUsize>,
    before: Hook,
    after: Hook,
}

#[async_trait]
impl HttpClient for Hooked {
    async fn send(
        &self,
        request: http::Request<Bytes>,
        limits: HttpLimits,
    ) -> Result<http::Response<Bytes>, HttpError> {
        let refreshing = url::form_urlencoded::parse(request.body())
            .any(|(name, value)| name == "grant_type" && value == "refresh_token");
        if !refreshing {
            return self.inner.send(request, limits).await;
        }
        self.exchanges.fetch_add(1, Ordering::SeqCst);
        (self.before)().await;
        let response = self.inner.send(request, limits).await;
        (self.after)().await;
        response
    }
}

impl World {
    /// One BFF instance as a separate process would build it.
    fn instance(&self, store: Arc<dyn SessionStore>, before: Hook, after: Hook) -> App {
        let http = Hooked {
            inner: Embedded::over(self.fixture.server.clone()),
            exchanges: self.exchanges.clone(),
            before,
            after,
        };
        let client = DirectClient::new(
            DirectClientOptions::new(CLIENT_ID, Arc::new(http))
                .with_client_secret(CLIENT_SECRET)
                .with_redirect_uri(REDIRECT_URI)
                .with_allow_insecure_endpoints(true)
                .with_expected_issuer(crate::ISSUER)
                .with_endpoints(
                    AuthorizationServerEndpoints::new()
                        .with_jwks(crate::JWKS_URL)
                        .with_authorization(AUTHORIZE_URL)
                        .with_token(TOKEN_URL),
                ),
        )
        .unwrap();
        App::new(
            Bff::builder(
                Arc::new(client),
                store,
                Arc::new(MemoryAuthRequestStorageFactory::new()),
            )
            .spawn(thread_spawn())
            .default_return_to("/home")
            .cookie(insecure_cookie())
            .csrf(udibo_oauth2::bff::CsrfOptions::disabled())
            .refresh_skew(Duration::from_secs(60))
            .build()
            .unwrap(),
        )
    }

    fn exchanges(&self) -> usize {
        self.exchanges.load(Ordering::SeqCst)
    }

    fn expect_signed_in(&self, response: &Response) {
        assert_eq!(response.status(), StatusCode::OK, "{response:?}");
        assert_eq!(
            bearer_user(&self.fixture, response).as_deref(),
            Some("user-1"),
            "{response:?}"
        );
    }

    fn expect_family_alive(&self, shared: &MemorySessionStore, cookie: &str) {
        let session = run(shared.read(value_of(cookie)))
            .unwrap()
            .expect("the session must survive the race");
        let refresh_token = session.refresh_token.unwrap();
        assert!(
            run(self
                .fixture
                .tokens
                .get_refresh_token(refresh_token.expose_secret()))
            .unwrap()
            .is_some(),
            "the stored refresh token must still be live at the server"
        );
    }

    fn expect_no_reuse(&self) {
        assert_eq!(self.reuse.load(Ordering::SeqCst), 0);
    }
}

fn value_of(cookie: &str) -> &str {
    cookie.split_once('=').unwrap().1
}

/// One instance's handle on the shared store: it signals its first read,
/// and can hold that read's answer until the test lets it through.
struct InstanceStore {
    shared: Arc<MemorySessionStore>,
    first_read: Arc<Latch>,
    hold_first_read: Option<Arc<Latch>>,
    reads: AtomicUsize,
    lock_fails: bool,
}

impl InstanceStore {
    fn new(shared: &Arc<MemorySessionStore>) -> Self {
        Self {
            shared: shared.clone(),
            first_read: Arc::default(),
            hold_first_read: None,
            reads: AtomicUsize::new(0),
            lock_fails: false,
        }
    }
}

#[async_trait]
impl SessionStore for InstanceStore {
    async fn create(&self, data: SessionData) -> Result<String, ServiceError> {
        self.shared.create(data).await
    }

    async fn read(&self, cookie_value: &str) -> Result<Option<SessionData>, ServiceError> {
        let data = self.shared.read(cookie_value).await;
        if self.reads.fetch_add(1, Ordering::SeqCst) == 0 {
            self.first_read.set();
            if let Some(hold) = &self.hold_first_read {
                hold.wait();
            }
        }
        data
    }

    async fn update(&self, cookie_value: &str, data: SessionData) -> Result<String, ServiceError> {
        self.shared.update(cookie_value, data).await
    }

    async fn destroy(&self, cookie_value: &str) -> Result<(), ServiceError> {
        self.shared.destroy(cookie_value).await
    }

    fn max_age(&self) -> Option<Duration> {
        self.shared.max_age()
    }

    fn refresh_lock(&self) -> Option<&dyn RefreshLockStore> {
        Some(self)
    }

    fn backchannel_logout(&self) -> Option<&dyn BackchannelLogoutStore> {
        None
    }
}

#[async_trait]
impl RefreshLockStore for InstanceStore {
    async fn with_refresh_lock(
        &self,
        cookie_value: &str,
        refresh: LockedRefresh,
    ) -> Result<(), ServiceError> {
        if self.lock_fails {
            return Err(OAuth2Error::new(ErrorCode::TemporarilyUnavailable, "lock_timeout").into());
        }
        self.shared.with_refresh_lock(cookie_value, refresh).await
    }
}

fn me(app: &App, cookie: &str) -> Response {
    app.send(Req::get("/api/me").cookie(cookie))
}

fn session_cookie_cleared(response: &Response) -> bool {
    set_cookies(response)
        .iter()
        .any(|cookie| cookie.starts_with(&format!("{SESSION}=;")) && cookie.contains("Max-Age=0"))
}

#[test]
fn spends_the_refresh_token_once_when_two_instances_refresh_one_session_at_the_same_time() {
    let world = world(Duration::from_secs(1), None);
    let shared = Arc::new(MemorySessionStore::new());
    let store_a = Arc::new(InstanceStore::new(&shared));
    let store_b = Arc::new(InstanceStore::new(&shared));
    let a = world.instance(store_a.clone(), after_latch(&store_b.first_read), noop());
    let b = world.instance(store_b.clone(), after_latch(&store_a.first_read), noop());
    let cookie = a.login_cookie(&world.fixture);
    for store in [&store_a, &store_b] {
        store.reads.store(0, Ordering::SeqCst);
        store.first_read.reset();
    }

    let (res_a, res_b) = std::thread::scope(|scope| {
        let pending_a = scope.spawn(|| me(&a, &cookie));
        let pending_b = scope.spawn(|| me(&b, &cookie));
        (pending_a.join().unwrap(), pending_b.join().unwrap())
    });

    world.expect_signed_in(&res_a);
    world.expect_signed_in(&res_b);
    assert!(res_a.headers().get(SET_COOKIE).is_none());
    assert!(res_b.headers().get(SET_COOKIE).is_none());
    assert_eq!(world.exchanges(), 1);
    world.expect_no_reuse();
    world.expect_family_alive(&shared, &cookie);
}

#[test]
fn uses_a_peers_rotation_instead_of_replaying_the_old_refresh_token_when_the_session_was_read_just_before_it()
 {
    let world = world(Duration::from_secs(1), None);
    let shared = Arc::new(MemorySessionStore::new());
    let peer_done = Arc::new(Latch::default());
    let mut store_b = InstanceStore::new(&shared);
    store_b.hold_first_read = Some(peer_done.clone());
    let store_b = Arc::new(store_b);
    let a = world.instance(Arc::new(InstanceStore::new(&shared)), noop(), noop());
    let b = world.instance(store_b.clone(), noop(), noop());
    let cookie = a.login_cookie(&world.fixture);

    let res_b = std::thread::scope(|scope| {
        let pending_b = scope.spawn(|| me(&b, &cookie));
        store_b.first_read.wait();
        world.expect_signed_in(&me(&a, &cookie));
        peer_done.set();
        pending_b.join().unwrap()
    });

    world.expect_signed_in(&res_b);
    assert_eq!(world.exchanges(), 1);
    world.expect_no_reuse();
    world.expect_family_alive(&shared, &cookie);
}

#[test]
fn signs_out_without_spending_the_refresh_token_when_the_session_ended_while_the_request_waited() {
    let world = world(Duration::from_secs(1), None);
    let shared = Arc::new(MemorySessionStore::new());
    let logged_out = Arc::new(Latch::default());
    let mut store_b = InstanceStore::new(&shared);
    store_b.hold_first_read = Some(logged_out.clone());
    let store_b = Arc::new(store_b);
    let a = world.instance(Arc::new(InstanceStore::new(&shared)), noop(), noop());
    let b = world.instance(store_b.clone(), noop(), noop());
    let cookie = a.login_cookie(&world.fixture);

    let res_b = std::thread::scope(|scope| {
        let pending_b = scope.spawn(|| me(&b, &cookie));
        store_b.first_read.wait();
        a.send(Req::post("/auth/logout").cookie(&cookie));
        logged_out.set();
        pending_b.join().unwrap()
    });

    assert_eq!(res_b.status(), StatusCode::OK, "{res_b:?}");
    assert_eq!(
        crate::body_text(&res_b),
        "",
        "the request goes on with no token, which the resource server answers 401"
    );
    assert_eq!(world.exchanges(), 0);
}

#[test]
fn answers_502_and_keeps_the_session_when_the_store_cannot_take_the_refresh_lock() {
    let world = world(Duration::from_secs(1), None);
    let shared = Arc::new(MemorySessionStore::new());
    let mut store = InstanceStore::new(&shared);
    store.lock_fails = true;
    let app = world.instance(Arc::new(store), noop(), noop());
    let cookie = app.login_cookie(&world.fixture);

    let response = me(&app, &cookie);

    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(json(&response)["error"], "temporarily_unavailable");
    assert!(response.headers().get(SET_COOKIE).is_none());
    assert_eq!(world.exchanges(), 0);
    assert!(run(shared.read(value_of(&cookie))).unwrap().is_some());
}

const LEASE: Duration = Duration::from_secs(1);

/// The store's clock and timers: time moves only when a test moves it.
/// [`FakeTime::stall`] jumps the clock without firing timers, as a process
/// that stopped would see it; [`FakeTime::tick`] fires them on the way.
#[derive(Debug)]
struct FakeTime {
    now: Mutex<SystemTime>,
    wakers: Mutex<Vec<Waker>>,
}

impl Clock for FakeTime {
    fn now(&self) -> SystemTime {
        *self.now.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct FakeSleep {
    time: Arc<FakeTime>,
    until: SystemTime,
}

impl Future for FakeSleep {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<()> {
        let mut wakers = self
            .time
            .wakers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if self.time.now() >= self.until {
            return Poll::Ready(());
        }
        wakers.push(cx.waker().clone());
        Poll::Pending
    }
}

impl FakeTime {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            now: Mutex::new(SystemTime::now()),
            wakers: Mutex::new(Vec::new()),
        })
    }

    fn sleep(self: &Arc<Self>) -> Sleep {
        let time = self.clone();
        Arc::new(move |duration| {
            let until = time.now() + duration;
            Box::pin(FakeSleep {
                time: time.clone(),
                until,
            })
        })
    }

    fn stall(&self) {
        *self.now.lock().unwrap_or_else(PoisonError::into_inner) += 3 * LEASE;
    }

    fn tick(&self, by: Duration) {
        let step = Duration::from_millis(50);
        let mut left = by;
        while !left.is_zero() {
            let advance = step.min(left);
            left -= advance;
            let wakers = {
                let mut wakers = self.wakers.lock().unwrap_or_else(PoisonError::into_inner);
                *self.now.lock().unwrap_or_else(PoisonError::into_inner) += advance;
                std::mem::take(&mut *wakers)
            };
            wakers.into_iter().for_each(Waker::wake);
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

fn leased(time: &Arc<FakeTime>) -> MemorySessionStore {
    MemorySessionStore::new()
        .with_clock(time.clone())
        .with_refresh_lease(LEASE, time.sleep())
}

fn lease_world() -> World {
    world(Duration::from_secs(30), Some(Duration::from_secs(300)))
}

fn stored_refresh_token(shared: &MemorySessionStore, cookie: &str) -> Option<String> {
    run(shared.read(value_of(cookie)))
        .unwrap()
        .and_then(|session| session.refresh_token)
        .map(|token| token.expose_secret().to_owned())
}

fn hold(barrier: &Arc<Barrier>) -> Hook {
    let barrier = barrier.clone();
    Arc::new(move || {
        barrier.reached.set();
        Box::pin(barrier.opened.reached())
    })
}

#[test]
fn lets_the_instance_that_took_over_refresh_and_the_former_holder_use_its_tokens_when_it_resumes() {
    let world = lease_world();
    let time = FakeTime::new();
    let shared = Arc::new(leased(&time));
    let stalled = Arc::new(Barrier::default());
    let a = world.instance(shared.clone(), hold(&stalled), noop());
    let b = world.instance(shared.clone(), noop(), noop());
    let cookie = a.login_cookie(&world.fixture);

    let (res_a, res_b) = std::thread::scope(|scope| {
        let pending_a = scope.spawn(|| me(&a, &cookie));
        stalled.reached.wait();
        time.stall();
        let res_b = me(&b, &cookie);
        stalled.opened.set();
        (pending_a.join().unwrap(), res_b)
    });

    world.expect_signed_in(&res_b);
    world.expect_signed_in(&res_a);
    world.expect_no_reuse();
    world.expect_family_alive(&shared, &cookie);
}

#[test]
fn keeps_the_session_the_new_holder_is_refreshing_when_the_former_holder_resumes_and_is_refused() {
    let world = lease_world();
    let time = FakeTime::new();
    let shared = Arc::new(leased(&time));
    let stalled = Arc::new(Barrier::default());
    let new_holder_exchanged = Arc::new(Barrier::default());
    let a = world.instance(shared.clone(), hold(&stalled), noop());
    let b = world.instance(shared.clone(), noop(), hold(&new_holder_exchanged));
    let cookie = a.login_cookie(&world.fixture);
    let original = stored_refresh_token(&shared, &cookie);

    let (res_a, after_former_holder, res_b) = std::thread::scope(|scope| {
        let pending_a = scope.spawn(|| me(&a, &cookie));
        stalled.reached.wait();
        time.stall();
        let pending_b = scope.spawn(|| me(&b, &cookie));
        new_holder_exchanged.reached.wait();
        stalled.opened.set();
        let res_a = pending_a.join().unwrap();
        let after_former_holder = stored_refresh_token(&shared, &cookie);
        new_holder_exchanged.opened.set();
        (res_a, after_former_holder, pending_b.join().unwrap())
    });

    assert_eq!(
        after_former_holder, original,
        "the former holder ended the session the new holder was refreshing"
    );
    assert_eq!(
        res_a.status(),
        StatusCode::BAD_GATEWAY,
        "a refused destroy must answer 502, not sign the browser out"
    );
    assert!(!session_cookie_cleared(&res_a));
    world.expect_signed_in(&res_b);
    assert_eq!(world.exchanges(), 2);
    world.expect_no_reuse();
    world.expect_family_alive(&shared, &cookie);
}

#[test]
fn refuses_the_write_of_a_holder_that_stalled_past_its_lease_and_exchanged_first_and_the_new_holder_ends_the_session()
 {
    let world = lease_world();
    let time = FakeTime::new();
    let shared = Arc::new(leased(&time));
    let stalled = Arc::new(Barrier::default());
    let new_holder_held = Arc::new(Barrier::default());
    let a = world.instance(shared.clone(), hold(&stalled), noop());
    let b = world.instance(shared.clone(), hold(&new_holder_held), noop());
    let cookie = a.login_cookie(&world.fixture);
    let original = stored_refresh_token(&shared, &cookie);

    let (res_a, after_former_holder, res_b) = std::thread::scope(|scope| {
        let pending_a = scope.spawn(|| me(&a, &cookie));
        stalled.reached.wait();
        time.stall();
        let pending_b = scope.spawn(|| me(&b, &cookie));
        new_holder_held.reached.wait();
        stalled.opened.set();
        let res_a = pending_a.join().unwrap();
        let after_former_holder = stored_refresh_token(&shared, &cookie);
        new_holder_held.opened.set();
        (res_a, after_former_holder, pending_b.join().unwrap())
    });

    assert_eq!(
        after_former_holder, original,
        "a holder that lost its lease wrote the tokens it exchanged"
    );
    assert_eq!(res_a.status(), StatusCode::BAD_GATEWAY);
    assert!(!session_cookie_cleared(&res_a));
    assert_eq!(res_b.status(), StatusCode::OK);
    assert_eq!(crate::body_text(&res_b), "", "signed out: no token");
    assert!(session_cookie_cleared(&res_b));
    assert!(run(shared.read(value_of(&cookie))).unwrap().is_none());
    world.expect_no_reuse();
}

#[test]
fn ends_the_session_when_the_holder_stopped_after_its_exchange_and_the_takeover_is_refused() {
    let world = lease_world();
    let time = FakeTime::new();
    let shared = Arc::new(leased(&time));
    let exchanged = Arc::new(Barrier::default());
    let a = world.instance(shared.clone(), noop(), hold(&exchanged));
    let b = world.instance(shared.clone(), noop(), noop());
    let cookie = a.login_cookie(&world.fixture);

    let (res_a, res_b) = std::thread::scope(|scope| {
        let pending_a = scope.spawn(|| me(&a, &cookie));
        exchanged.reached.wait();
        time.stall();
        let res_b = me(&b, &cookie);
        exchanged.opened.set();
        (pending_a.join().unwrap(), res_b)
    });

    assert_eq!(crate::body_text(&res_b), "", "signed out: no token");
    assert!(session_cookie_cleared(&res_b));
    assert_eq!(crate::body_text(&res_a), "", "signed out: no token");
    assert!(run(shared.read(value_of(&cookie))).unwrap().is_none());
    world.expect_no_reuse();
}

#[test]
fn renews_a_running_refreshs_lease_so_a_waiting_instance_answers_502_instead_of_spending_the_token_again()
 {
    let world = lease_world();
    let time = FakeTime::new();
    let shared = Arc::new(
        MemorySessionStore::new()
            .with_clock(time.clone())
            .with_refresh_lease(LEASE, time.sleep())
            .with_refresh_lock_wait(2 * LEASE, time.sleep()),
    );
    let exchange = Arc::new(Barrier::default());
    let a = world.instance(shared.clone(), hold(&exchange), noop());
    let b = world.instance(shared.clone(), noop(), noop());
    let cookie = a.login_cookie(&world.fixture);

    let (res_a, res_b) = std::thread::scope(|scope| {
        let pending_a = scope.spawn(|| me(&a, &cookie));
        exchange.reached.wait();
        let pending_b = scope.spawn(|| me(&b, &cookie));
        time.tick(3 * LEASE);
        let res_b = pending_b.join().unwrap();
        exchange.opened.set();
        (pending_a.join().unwrap(), res_b)
    });

    assert_eq!(
        world.exchanges(),
        1,
        "the waiter took the lease from a holder whose exchange was running"
    );
    assert_eq!(res_b.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(json(&res_b)["error"], "temporarily_unavailable");
    assert!(res_b.headers().get(SET_COOKIE).is_none());
    world.expect_signed_in(&res_a);
    world.expect_no_reuse();
    world.expect_family_alive(&shared, &cookie);
}

#[test]
fn keeps_the_rotated_tokens_when_the_request_is_dropped_after_the_server_rotated_them() {
    let world = world(Duration::from_secs(1), None);
    let shared = Arc::new(MemorySessionStore::new());
    let barrier = Arc::new(Barrier::default());
    let app = world.instance(
        Arc::new(InstanceStore::new(&shared)),
        noop(),
        hold(&barrier),
    );
    let cookie = app.login_cookie(&world.fixture);
    let before = stored_refresh_token(&shared, &cookie);

    {
        let mut request = std::pin::pin!(app.handle(Req::get("/api/me").cookie(&cookie).build()));
        while !*barrier
            .reached
            .set
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
        {
            assert!(
                futures_util::FutureExt::now_or_never(request.as_mut()).is_none(),
                "the request must wait for the refresh"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    barrier.opened.set();
    let mut after = stored_refresh_token(&shared, &cookie);
    for _ in 0..400 {
        if after != before {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
        after = stored_refresh_token(&shared, &cookie);
    }

    assert_ne!(
        after, before,
        "a request dropped after the server rotated the refresh token must not lose the new one"
    );
    assert_eq!(world.exchanges(), 1);
    world.expect_family_alive(&shared, &cookie);
    world.expect_signed_in(&me(&app, &cookie));
    world.expect_no_reuse();
}
