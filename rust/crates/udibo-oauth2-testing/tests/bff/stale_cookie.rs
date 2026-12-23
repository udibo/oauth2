//! `describe("a request carrying the cookie from before a refresh")`. The
//! resource server's 401 for a request that goes on without a token is the
//! `/api/*` echo's empty body here. Rust grace windows are a `Duration` and
//! a `usize`, so the not-a-number, infinite and fractional values the
//! TypeScript option check refuses cannot be written.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use http::StatusCode;
use serde_json::Value;
use udibo_oauth2::Response;
use udibo_oauth2::authorization::grants::RefreshTokenGrant;
use udibo_oauth2::bff::{
    Bff, BffBuilder, BffConfigError, CsrfOptions, EncryptedCookieSessionStore,
    MemoryAuthRequestStorageFactory, MemorySessionStore, RotatedCookieGrace, SessionStore,
};
use udibo_oauth2::client::{AuthorizationServerEndpoints, DirectClient, DirectClientOptions};
use udibo_oauth2::services::{TokenReader, TokenStore, TokenTypeHint, async_trait};
use udibo_oauth2::transport::{HttpClient, HttpError, HttpLimits};

use crate::instances::{CountReuse, Latch};
use crate::{
    AUTHORIZE_URL, App, CLIENT_ID, CLIENT_SECRET, Embedded, Fixture, REDIRECT_URI, REVOKE_URL, Req,
    SESSION, TOKEN_URL, TestClock, bearer_user, body_text, cookie_value, fixture_with_refresh,
    insecure_cookie, run, set_cookies, thread_spawn,
};

const SECRET: &str = "0123456789abcdef0123456789abcdef";

/// The exchange a held refresh received, and the points it signals and
/// waits at.
struct Hold {
    exchanged: Arc<Latch>,
    release: Arc<Latch>,
}

/// The embedded server, counting refresh exchanges and, while a [`Hold`]
/// is set, holding each refresh's answer after the server gave it.
struct Counting {
    inner: Arc<Embedded>,
    exchanges: Arc<AtomicUsize>,
    hold: Mutex<Option<Hold>>,
    successor: Mutex<Option<Value>>,
}

#[async_trait]
impl HttpClient for Counting {
    async fn send(
        &self,
        request: http::Request<Bytes>,
        limits: HttpLimits,
    ) -> Result<http::Response<Bytes>, HttpError> {
        let refreshing = url::form_urlencoded::parse(request.body())
            .any(|(name, value)| name == "grant_type" && value == "refresh_token");
        let response = self.inner.send(request, limits).await;
        if !refreshing {
            return response;
        }
        self.exchanges.fetch_add(1, Ordering::SeqCst);
        let held = self
            .hold
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|hold| (hold.exchanged.clone(), hold.release.clone()));
        if let (Some((exchanged, release)), Ok(answer)) = (held, &response) {
            *self
                .successor
                .lock()
                .unwrap_or_else(PoisonError::into_inner) =
                serde_json::from_slice(answer.body()).ok();
            exchanged.set();
            release.wait();
        }
        response
    }
}

struct World {
    fixture: Fixture,
    reuse: Arc<AtomicUsize>,
    http: Arc<Counting>,
}

fn world() -> World {
    let reuse = Arc::new(AtomicUsize::new(0));
    let fixture = fixture_with_refresh(
        Duration::from_secs(1),
        RefreshTokenGrant::new().on_token_reuse(CountReuse(reuse.clone())),
    );
    let http = Arc::new(Counting {
        inner: Embedded::over(fixture.server.clone()),
        exchanges: Arc::new(AtomicUsize::new(0)),
        hold: Mutex::new(None),
        successor: Mutex::new(None),
    });
    World {
        fixture,
        reuse,
        http,
    }
}

fn encrypted() -> Arc<dyn SessionStore> {
    Arc::new(
        EncryptedCookieSessionStore::builder(SECRET)
            .build()
            .unwrap(),
    )
}

impl World {
    fn builder(&self, store: Arc<dyn SessionStore>) -> BffBuilder {
        let client = DirectClient::new(
            DirectClientOptions::new(CLIENT_ID, self.http.clone())
                .with_client_secret(CLIENT_SECRET)
                .with_redirect_uri(REDIRECT_URI)
                .with_allow_insecure_endpoints(true)
                .with_expected_issuer(crate::ISSUER)
                .with_endpoints(
                    AuthorizationServerEndpoints::new()
                        .with_jwks(crate::JWKS_URL)
                        .with_authorization(AUTHORIZE_URL)
                        .with_token(TOKEN_URL)
                        .with_revocation(REVOKE_URL),
                ),
        )
        .unwrap();
        Bff::builder(
            Arc::new(client),
            store,
            Arc::new(MemoryAuthRequestStorageFactory::new()),
        )
        .spawn(thread_spawn())
        .default_return_to("/home")
        .cookie(insecure_cookie())
        .csrf(CsrfOptions::disabled())
        .refresh_skew(Duration::from_secs(60))
    }

    fn app(&self, edit: impl FnOnce(BffBuilder) -> BffBuilder) -> App {
        App::new(edit(self.builder(encrypted())).build().unwrap())
    }

    fn exchanges(&self) -> usize {
        self.http.exchanges.load(Ordering::SeqCst)
    }

    fn reuses(&self) -> usize {
        self.reuse.load(Ordering::SeqCst)
    }

    fn me(&self, app: &App, cookie: &str) -> Response {
        app.send(Req::get("/api/me").cookie(cookie))
    }

    fn expect_signed_in(&self, response: &Response) {
        assert_eq!(response.status(), StatusCode::OK, "{response:?}");
        assert_eq!(
            bearer_user(&self.fixture, response).as_deref(),
            Some("user-1"),
            "{response:?}"
        );
    }

    fn expect_signed_out(&self, response: &Response) {
        assert_eq!(response.status(), StatusCode::OK, "{response:?}");
        assert_eq!(
            body_text(response),
            "",
            "no token: the resource server answers 401"
        );
    }

    /// Signs in, then refreshes once with the cookie the sign-in set.
    fn refreshed_once(&self, app: &App) -> (String, String) {
        let stale = app.login_cookie(&self.fixture);
        let first = self.me(app, &stale);
        self.expect_signed_in(&first);
        let rotated = cookie_value(&first, SESSION).expect("the refresh must rotate the cookie");
        (stale, format!("{SESSION}={rotated}"))
    }

    fn expect_signed_out_without(&self, app: &App, cookie: &str, ended: &str) {
        let response = self.me(app, cookie);
        self.expect_signed_out(&response);
        assert!(
            !set_cookies(&response).join("\n").contains(ended),
            "a request sent before sign-out must not put the signed-out session's cookie back in \
             the browser"
        );
    }

    fn hold(&self) -> (Arc<Latch>, Arc<Latch>) {
        let exchanged = Arc::new(Latch::default());
        let release = Arc::new(Latch::default());
        *self
            .http
            .hold
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Hold {
            exchanged: exchanged.clone(),
            release: release.clone(),
        });
        (exchanged, release)
    }

    fn unhold(&self) {
        *self
            .http
            .hold
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// Runs `/api/me` with `stale` while a sign-out with `stale` lands
    /// between the refresh's exchange and its answer.
    fn sign_out_during_refresh(&self, app: &App, stale: &str) -> Response {
        let (exchanged, release) = self.hold();
        let first = std::thread::scope(|scope| {
            let in_flight = scope.spawn(|| self.me(app, stale));
            exchanged.wait();
            app.send(Req::post("/auth/logout").cookie(stale));
            release.set();
            in_flight.join().unwrap()
        });
        self.unhold();
        first
    }
}

#[test]
fn answers_it_with_the_session_the_refresh_produced_instead_of_replaying_the_old_refresh_token() {
    let world = world();
    let app = world.app(|bff| bff);
    let (stale, fresh) = world.refreshed_once(&app);

    let straggler = world.me(&app, &stale);

    world.expect_signed_in(&straggler);
    assert_eq!(
        format!("{SESSION}={}", cookie_value(&straggler, SESSION).unwrap()),
        fresh,
        "the straggler's response hands the browser the successor cookie"
    );
    assert_eq!(world.exchanges(), 1);
    assert_eq!(world.reuses(), 0);

    let after = world.me(&app, &fresh);
    assert_eq!(
        after.status(),
        StatusCode::OK,
        "the successor session must still work"
    );
}

#[test]
fn replays_the_old_refresh_token_once_the_grace_window_has_passed() {
    let world = world();
    let clock = TestClock::new();
    let app = world.app(|bff| {
        bff.clock(clock.clone())
            .rotated_cookie_grace(Some(RotatedCookieGrace {
                ttl: Duration::from_millis(50),
                ..RotatedCookieGrace::default()
            }))
    });
    let (stale, _) = world.refreshed_once(&app);
    clock.advance(Duration::from_millis(100));

    world.expect_signed_out(&world.me(&app, &stale));
    assert_eq!(world.reuses(), 1);
}

#[test]
fn replays_the_old_refresh_token_when_the_grace_is_turned_off() {
    let world = world();
    let app = world.app(|bff| bff.rotated_cookie_grace(None));
    let (stale, _) = world.refreshed_once(&app);

    world.expect_signed_out(&world.me(&app, &stale));
    assert_eq!(world.reuses(), 1);
}

#[test]
fn remembers_at_most_max_entries_replaced_cookies_dropping_the_oldest() {
    let world = world();
    let app = world.app(|bff| {
        bff.rotated_cookie_grace(Some(RotatedCookieGrace {
            max_entries: 1,
            ..RotatedCookieGrace::default()
        }))
    });
    let (older, _) = world.refreshed_once(&app);
    let (newer, _) = world.refreshed_once(&app);

    world.expect_signed_in(&world.me(&app, &newer));
    assert_eq!(world.reuses(), 0);

    world.expect_signed_out(&world.me(&app, &older));
    assert_eq!(world.reuses(), 1);
}

#[test]
fn does_not_hand_back_a_session_that_signed_out() {
    let world = world();
    let app = world.app(|bff| bff);
    let (stale, fresh) = world.refreshed_once(&app);
    app.send(Req::post("/auth/logout").cookie(&fresh));

    world.expect_signed_out_without(&app, &stale, &fresh);
}

#[test]
fn ends_the_grace_when_sign_out_carries_the_pre_refresh_cookie() {
    let world = world();
    let app = world.app(|bff| bff);
    let (stale, fresh) = world.refreshed_once(&app);
    app.send(Req::post("/auth/logout").cookie(&stale));

    world.expect_signed_out_without(&app, &stale, &fresh);
}

#[test]
fn does_not_hand_back_a_session_whose_sign_out_ran_while_its_refresh_was_in_flight() {
    let world = world();
    let app = world.app(|bff| bff);
    let stale = app.login_cookie(&world.fixture);

    let first = world.sign_out_during_refresh(&app, &stale);
    let fresh = format!(
        "{SESSION}={}",
        cookie_value(&first, SESSION).unwrap_or_default()
    );

    world.expect_signed_out_without(&app, &stale, &fresh);
}

fn ends_the_successor_when_sign_out_runs_during_a_refresh(
    store: Arc<dyn SessionStore>,
    late_response_sets_cookie: bool,
) {
    let world = world();
    let app = App::new(world.builder(store).build().unwrap());
    let stale = app.login_cookie(&world.fixture);

    let first = world.sign_out_during_refresh(&app, &stale);

    let successor = world
        .http
        .successor
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
        .unwrap();
    let refresh_token = successor["refresh_token"].as_str().unwrap();
    let access_token = successor["access_token"].as_str().unwrap();
    assert!(!refresh_token.is_empty());
    assert!(
        run(world.fixture.tokens.get_refresh_token(refresh_token))
            .unwrap()
            .is_none(),
        "the refresh token the in-flight refresh received must be dead at the authorization \
         server once sign-out answers"
    );
    assert!(
        run(world.fixture.tokens.get_token(access_token))
            .unwrap()
            .is_none()
    );
    let replacement = cookie_value(&first, SESSION);
    if !late_response_sets_cookie {
        assert_eq!(replacement, None);
        return;
    }
    let revived = world.me(&app, &format!("{SESSION}={}", replacement.unwrap()));
    world.expect_signed_out(&revived);
    assert_eq!(
        world.reuses(),
        1,
        "the revived cookie's refresh presents a revoked token, which the authorization server \
         cannot tell from a replay"
    );
}

#[test]
fn ends_the_successor_at_the_authorization_server_when_sign_out_runs_during_a_refresh_encrypted_cookie_session_store()
 {
    ends_the_successor_when_sign_out_runs_during_a_refresh(encrypted(), true);
}

#[test]
fn ends_the_successor_at_the_authorization_server_when_sign_out_runs_during_a_refresh_memory_session_store()
 {
    ends_the_successor_when_sign_out_runs_during_a_refresh(
        Arc::new(MemorySessionStore::new()),
        false,
    );
}

#[test]
fn does_not_hand_back_the_previous_session_after_a_sign_in_replaces_it() {
    let world = world();
    let app = world.app(|bff| bff);
    let (stale, fresh) = world.refreshed_once(&app);

    let sign_in = app.complete_login_with(&world.fixture, "/auth/login", |request| {
        request.cookie(&fresh)
    });
    assert!(cookie_value(&sign_in, SESSION).is_some());

    world.expect_signed_out_without(&app, &stale, &fresh);
}

#[test]
fn does_not_hand_back_a_session_the_authorization_server_refused_to_refresh() {
    let world = world();
    let app = world.app(|bff| bff);
    let (stale, fresh) = world.refreshed_once(&app);
    let (_, value) = fresh.split_once('=').unwrap();
    let successor = run(encrypted().read(value)).unwrap().unwrap();
    run(world.fixture.tokens.revoke(
        successor.refresh_token.unwrap().expose_secret(),
        TokenTypeHint::RefreshToken,
    ))
    .unwrap();

    world.expect_signed_out(&world.me(&app, &fresh));

    world.expect_signed_out_without(&app, &stale, &fresh);
}

#[test]
fn refuses_a_grace_window_of_zero() {
    let world = world();
    let ttl = world
        .builder(encrypted())
        .rotated_cookie_grace(Some(RotatedCookieGrace {
            ttl: Duration::ZERO,
            ..RotatedCookieGrace::default()
        }))
        .build()
        .err()
        .unwrap();
    assert!(matches!(ttl, BffConfigError::Duration { .. }), "{ttl:?}");
    let entries = world
        .builder(encrypted())
        .rotated_cookie_grace(Some(RotatedCookieGrace {
            max_entries: 0,
            ..RotatedCookieGrace::default()
        }))
        .build()
        .err()
        .unwrap();
    assert!(
        matches!(entries, BffConfigError::Zero { .. }),
        "{entries:?}"
    );
}
