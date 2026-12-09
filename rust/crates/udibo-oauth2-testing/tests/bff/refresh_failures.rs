//! `describe("transient refresh failures")` and `describe("a refused
//! refresh whose fenced destroy loses a race")`.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use http::StatusCode;
use http::header::SET_COOKIE;
use udibo_oauth2::bff::{
    BackchannelLogoutStore, LockedRefresh, MemorySessionStore, RefreshLease, RefreshLockStore,
    SessionData, SessionStore,
};
use udibo_oauth2::client::{
    AuthorizationServerEndpoints, DirectClient, DirectClientOptions, TokenBundle,
};
use udibo_oauth2::error::ServiceError;
use udibo_oauth2::services::async_trait;
use udibo_oauth2::transport::{HttpClient, HttpError, HttpLimits};
use udibo_oauth2_testing::bff::{TestSession, create_test_session};

use crate::{
    AUTHORIZE_URL, App, CLIENT_ID, CLIENT_SECRET, REDIRECT_URI, Req, SESSION, Setup, TOKEN_URL,
    body_text, fixture, json, run, set_cookies,
};

struct Unreachable;

#[async_trait]
impl HttpClient for Unreachable {
    async fn send(
        &self,
        _request: http::Request<Bytes>,
        _limits: HttpLimits,
    ) -> Result<http::Response<Bytes>, HttpError> {
        Err(HttpError::Transport(Box::new(std::io::Error::other(
            "connection reset",
        ))))
    }
}

fn expiring_session(bff: &udibo_oauth2::bff::Bff, refresh_token: &str) -> String {
    let mut tokens = TokenBundle::new("expiring-access-token");
    tokens.access_token_expires_at = Some(SystemTime::now() + Duration::from_secs(5));
    run(create_test_session(
        bff,
        TestSession::default()
            .with_tokens(tokens)
            .with_refresh_token(refresh_token),
    ))
    .unwrap()
}

fn cookie_value_of(cookie: &str) -> &str {
    cookie.split_once('=').unwrap().1
}

fn unreachable_client() -> Arc<DirectClient> {
    Arc::new(
        DirectClient::new(
            DirectClientOptions::new(CLIENT_ID, Arc::new(Unreachable))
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
        .unwrap(),
    )
}

fn unavailable_app(store: Arc<MemorySessionStore>) -> App {
    App::new(
        fixture()
            .setup(Setup {
                client: Some(unreachable_client()),
                store: Some(store),
                ..Setup::default()
            })
            .refresh_skew(Duration::from_secs(60))
            .build()
            .unwrap(),
    )
}

#[test]
fn answers_502_from_attach_token_instead_of_signing_the_user_out() {
    let store = Arc::new(MemorySessionStore::new());
    let app = unavailable_app(store.clone());
    let cookie = expiring_session(&app.bff, "refresh-1");

    let response = app.send(Req::get("/api/me").cookie(&cookie));

    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(json(&response)["error"], "temporarily_unavailable");
    assert!(response.headers().get(SET_COOKIE).is_none());
    assert!(
        run(store.read(cookie_value_of(&cookie))).unwrap().is_some(),
        "one bad minute at the IdP must not end the session"
    );
    assert_eq!(app.api_calls(), 0);
}

#[test]
fn answers_502_from_protect_instead_of_signing_the_user_out() {
    let fixture = fixture();
    let store = Arc::new(MemorySessionStore::new());
    let app = unavailable_app(store.clone());
    let resource = crate::protect::resource_server(&fixture);
    let cookie = expiring_session(&app.bff, "refresh-1");

    let response = run(crate::protect::guard(
        &app.bff,
        &resource,
        Req::get("/api/me").cookie(&cookie).build(),
        None,
    ));

    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(json(&response)["error"], "temporarily_unavailable");
    assert!(run(store.read(cookie_value_of(&cookie))).unwrap().is_some());
}

/// What changes the session between the BFF's re-read and its refused
/// destroy.
#[derive(Clone, Copy)]
enum Race {
    Nothing,
    SignOut,
    PeerRefresh,
}

/// A store whose lease refuses every destroy, after the race has changed
/// the session the way a peer or a sign-out would.
struct RacedLeaseStore {
    inner: Arc<MemorySessionStore>,
    race: Mutex<Race>,
}

impl RacedLeaseStore {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Arc::new(MemorySessionStore::new()),
            race: Mutex::new(Race::Nothing),
        })
    }

    fn set_race(&self, race: Race) {
        *self.race.lock().unwrap_or_else(PoisonError::into_inner) = race;
    }
}

struct RacedLease {
    lease: Arc<dyn RefreshLease>,
    store: Arc<MemorySessionStore>,
    cookie_value: String,
    race: Race,
}

#[async_trait]
impl RefreshLease for RacedLease {
    async fn update(&self, data: SessionData) -> Result<String, ServiceError> {
        self.lease.update(data).await
    }

    async fn destroy(&self, _refresh_token: &str) -> Result<bool, ServiceError> {
        match self.race {
            Race::Nothing => {}
            Race::SignOut => self.store.destroy(&self.cookie_value).await?,
            Race::PeerRefresh => {
                let mut session = self.store.read(&self.cookie_value).await?.unwrap();
                let mut tokens = TokenBundle::new("peer-access-token");
                tokens.access_token_expires_at =
                    Some(SystemTime::now() + Duration::from_secs(3600));
                session.tokens = tokens;
                session.refresh_token = Some("peer-refresh-token".into());
                self.store.update(&self.cookie_value, session).await?;
            }
        }
        Ok(false)
    }
}

#[async_trait]
impl RefreshLockStore for RacedLeaseStore {
    async fn with_refresh_lock(
        &self,
        cookie_value: &str,
        refresh: LockedRefresh,
    ) -> Result<(), ServiceError> {
        let store = self.inner.clone();
        let race = *self.race.lock().unwrap_or_else(PoisonError::into_inner);
        let owned = cookie_value.to_owned();
        self.inner
            .with_refresh_lock(
                cookie_value,
                Box::new(move |lease| {
                    refresh(Arc::new(RacedLease {
                        lease,
                        store,
                        cookie_value: owned,
                        race,
                    }))
                }),
            )
            .await
    }
}

#[async_trait]
impl SessionStore for RacedLeaseStore {
    async fn create(&self, data: SessionData) -> Result<String, ServiceError> {
        self.inner.create(data).await
    }

    async fn read(&self, cookie_value: &str) -> Result<Option<SessionData>, ServiceError> {
        self.inner.read(cookie_value).await
    }

    async fn update(&self, cookie_value: &str, data: SessionData) -> Result<String, ServiceError> {
        self.inner.update(cookie_value, data).await
    }

    async fn destroy(&self, cookie_value: &str) -> Result<(), ServiceError> {
        self.inner.destroy(cookie_value).await
    }

    fn max_age(&self) -> Option<Duration> {
        self.inner.max_age()
    }

    fn refresh_lock(&self) -> Option<&dyn RefreshLockStore> {
        Some(self)
    }

    fn backchannel_logout(&self) -> Option<&dyn BackchannelLogoutStore> {
        self.inner.backchannel_logout()
    }
}

fn raced_app(store: &Arc<RacedLeaseStore>) -> (App, String) {
    let fixture = fixture();
    let app = App::new(
        fixture
            .bff_with_store(store.clone())
            .refresh_skew(Duration::from_secs(60))
            .build()
            .unwrap(),
    );
    let cookie = expiring_session(&app.bff, "refresh-the-server-never-issued");
    (app, cookie)
}

fn session_cookie_cleared(response: &udibo_oauth2::Response) -> bool {
    set_cookies(response)
        .iter()
        .any(|cookie| cookie.starts_with(&format!("{SESSION}=;")) && cookie.contains("Max-Age=0"))
}

#[test]
fn signs_out_when_the_session_ended_before_the_refused_destroy() {
    let store = RacedLeaseStore::new();
    let (app, cookie) = raced_app(&store);
    store.set_race(Race::SignOut);

    let response = app.send(Req::get("/api/token").cookie(&cookie));

    assert_eq!(
        response.status(),
        StatusCode::OK,
        "a session that no longer exists has no new holder to protect, so the refresh ends \
         signed out rather than answering 502"
    );
    assert_eq!(body_text(&response), "");
    assert!(session_cookie_cleared(&response));
}

#[test]
fn uses_the_tokens_a_peer_stored_before_the_refused_destroy() {
    let store = RacedLeaseStore::new();
    let (app, cookie) = raced_app(&store);
    store.set_race(Race::PeerRefresh);

    let response = app.send(Req::get("/api/token").cookie(&cookie));

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        body_text(&response),
        "Bearer peer-access-token",
        "a peer stored fresh tokens while this refresh was refused, so the request must carry \
         them instead of failing"
    );
    assert!(!session_cookie_cleared(&response));
    let stored = run(store.read(cookie_value_of(&cookie))).unwrap().unwrap();
    assert_eq!(
        stored
            .refresh_token
            .as_ref()
            .map(|token| token.expose_secret()),
        Some("peer-refresh-token")
    );
}

/// A store with no refresh lock whose first `update` panics.
struct PanicsOnce {
    inner: MemorySessionStore,
    updates: std::sync::atomic::AtomicUsize,
}

#[async_trait]
impl SessionStore for PanicsOnce {
    async fn create(&self, data: SessionData) -> Result<String, ServiceError> {
        self.inner.create(data).await
    }

    async fn read(&self, value: &str) -> Result<Option<SessionData>, ServiceError> {
        self.inner.read(value).await
    }

    async fn update(&self, value: &str, data: SessionData) -> Result<String, ServiceError> {
        if self
            .updates
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            == 0
        {
            panic!("the store panicked during a refresh");
        }
        self.inner.update(value, data).await
    }

    async fn destroy(&self, value: &str) -> Result<(), ServiceError> {
        self.inner.destroy(value).await
    }
}

#[test]
fn a_refresh_whose_task_panicked_is_tried_again_by_the_next_request() {
    let fixture = crate::fixture_with(Duration::from_secs(30));
    let store = Arc::new(PanicsOnce {
        inner: MemorySessionStore::new(),
        updates: std::sync::atomic::AtomicUsize::new(0),
    });
    let app = App::new(
        fixture
            .bff_with_store(store.clone())
            .refresh_skew(Duration::from_secs(60))
            .build()
            .unwrap(),
    );
    let cookie = app.login_cookie(&fixture);

    let first = app.send(Req::get("/api/me").cookie(&cookie));
    let refreshes = fixture.http.calls("/token");
    let second = app.send(Req::get("/api/me").cookie(&cookie));

    assert_eq!(first.status(), StatusCode::BAD_GATEWAY);
    assert_ne!(
        second.status(),
        StatusCode::BAD_GATEWAY,
        "a refresh that never finished must not answer for every later request"
    );
    assert_eq!(fixture.http.calls("/token"), refreshes + 1);
}
