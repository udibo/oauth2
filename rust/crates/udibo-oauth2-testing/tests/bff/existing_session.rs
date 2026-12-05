//! `describe("a sign-in in a browser that already holds a session")`. The
//! `/api/*` route answers through `attach_token` alone; the TypeScript
//! cases also run the resource server's `protect`, which slice C adds.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use http::StatusCode;
use http::header::LOCATION;
use udibo_oauth2::Response;
use udibo_oauth2::bff::{
    Bff, BffBuilder, BffCookieOptions, CookieMaxAge, EncryptedCookieSessionStore, SameSite,
    SessionMode, SessionStore,
};
use udibo_oauth2::services::TokenStore;
use udibo_oauth2_testing::bff::{TestSession, create_test_session};

use crate::{
    App, Directory, Fixture, ISSUER, LiveStore, RecordingStorage, Req, Rotation, SESSION, Setup,
    SignedIn, base64url, cookie_value, fixture, fixture_with, header, insecure_cookie, jar, json,
    now_seconds, probe, query_param, run,
};

fn live_app(fixture: &Fixture, store: &Arc<LiveStore>) -> App {
    App::new(fixture.bff_with_store(store.clone()).build().unwrap())
}

fn strict_cookie() -> BffCookieOptions {
    let mut cookie = insecure_cookie();
    cookie.cookie.same_site = Some(SameSite::Strict);
    cookie
}

fn strict_app(fixture: &Fixture, store: &Arc<LiveStore>) -> App {
    App::new(
        fixture
            .bff_with_store(store.clone())
            .cookie(strict_cookie())
            .build()
            .unwrap(),
    )
}

fn session_of(response: &Response) -> String {
    cookie_value(response, SESSION).unwrap()
}

fn sign_in(app: &App, fixture: &Fixture) -> String {
    session_of(&app.complete_login(fixture))
}

fn sign_in_again(app: &App, fixture: &Fixture, earlier: &str, login_path: &str) -> Response {
    let pair = format!("{SESSION}={earlier}");
    app.complete_login_with(fixture, login_path, |request| request.cookie(&pair))
}

fn sign_in_again_without_callback_cookie(
    app: &App,
    fixture: &Fixture,
    earlier: &str,
    callback_cookie: Option<&str>,
) -> Response {
    let login = app.send(Req::get("/auth/login").cookie(&format!("{SESSION}={earlier}")));
    let callback = fixture.authorize(&header(&login, LOCATION).unwrap());
    let mut cookies = jar(&login);
    if let Some(value) = callback_cookie {
        cookies.push(format!("{SESSION}={value}"));
    }
    app.send(Req::get(callback.strip_prefix(ISSUER).unwrap()).cookies(&cookies))
}

fn is_hex_64(value: Option<String>) -> bool {
    value.is_some_and(|value| {
        value.len() == 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

#[test]
fn destroys_the_session_it_replaces_so_the_earlier_cookie_reads_as_signed_out() {
    let fixture = fixture();
    let store = LiveStore::new();
    let app = live_app(&fixture, &store);
    let earlier = sign_in(&app, &fixture);

    let response = sign_in_again(&app, &fixture, &earlier, "/auth/login");
    assert_eq!(response.status(), StatusCode::FOUND);
    let current = session_of(&response);

    assert_ne!(current, earlier);
    assert!(run(store.read(&earlier)).unwrap().is_none());
    assert!(!probe(&app, &earlier));
    assert!(probe(&app, &current));
    assert_eq!(store.live(), [current]);
}

#[test]
fn destroys_the_session_held_at_login_when_the_callback_arrives_without_its_cookie() {
    let fixture = fixture();
    let store = LiveStore::new();
    let app = live_app(&fixture, &store);
    let earlier = sign_in(&app, &fixture);

    let response = sign_in_again_without_callback_cookie(&app, &fixture, &earlier, None);
    assert_eq!(response.status(), StatusCode::FOUND);
    let current = session_of(&response);

    assert!(!probe(&app, &earlier));
    assert!(probe(&app, &current));
    assert_eq!(store.live(), [current]);
}

#[test]
fn destroys_both_the_session_held_at_login_and_the_one_the_callback_carries() {
    let fixture = fixture();
    let store = LiveStore::new();
    let app = live_app(&fixture, &store);
    let at_login = sign_in(&app, &fixture);
    let at_callback = sign_in(&app, &fixture);

    let response =
        sign_in_again_without_callback_cookie(&app, &fixture, &at_login, Some(&at_callback));
    let current = session_of(&response);

    assert!(!probe(&app, &at_login));
    assert!(!probe(&app, &at_callback));
    assert_eq!(store.live(), [current]);
}

/// A browser that drops cookies set with `Max-Age=0` and leaves the session
/// cookie off every callback, as `SameSite=Strict` does on a cross-site
/// redirect.
#[derive(Default)]
struct StrictBrowser {
    jar: HashMap<String, String>,
}

impl StrictBrowser {
    fn keep(&mut self, response: &Response) {
        for header in crate::set_cookies(response) {
            let mut parts = header.split(';');
            let pair = parts.next().unwrap();
            let (name, value) = pair.split_once('=').unwrap();
            let name = name.trim().to_owned();
            if parts.any(|attribute| attribute.trim().eq_ignore_ascii_case("max-age=0")) {
                self.jar.remove(&name);
            } else {
                self.jar.insert(name, value.to_owned());
            }
        }
    }

    fn cookie(&self, name: &str) -> Option<String> {
        self.jar.get(name).cloned()
    }

    fn set(&mut self, name: &str, value: String) {
        self.jar.insert(name.to_owned(), value);
    }

    fn request(&self, target: &str, with_session: bool) -> Req {
        let pairs: Vec<String> = self
            .jar
            .iter()
            .filter(|(name, _)| with_session || name.as_str() != SESSION)
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        Req::get(target).cookies(&pairs)
    }

    fn start(&mut self, app: &App, fixture: &Fixture, with_session: bool) -> String {
        let login = app.send(self.request("/auth/login", with_session));
        self.keep(&login);
        let callback = fixture.authorize(&header(&login, LOCATION).unwrap());
        callback.strip_prefix(ISSUER).unwrap().to_owned()
    }

    fn finish(&mut self, app: &App, callback_path: &str) -> Response {
        let response = app.send(self.request(callback_path, false));
        self.keep(&response);
        response
    }

    fn session(&self) -> String {
        self.cookie(SESSION).unwrap()
    }

    fn login_state(&self, app: &App) -> Option<String> {
        self.cookie(app.bff.login_state_cookie_name())
    }
}

#[test]
fn destroys_the_session_an_earlier_callback_opened_when_the_later_callback_completes() {
    let fixture = fixture();
    let store = LiveStore::new();
    let app = strict_app(&fixture, &store);
    let mut browser = StrictBrowser::default();
    let first = browser.start(&app, &fixture, false);
    let second = browser.start(&app, &fixture, false);

    assert_eq!(browser.finish(&app, &first).status(), StatusCode::FOUND);
    let opened = browser.session();
    assert_eq!(browser.finish(&app, &second).status(), StatusCode::FOUND);
    let current = browser.session();

    assert_ne!(current, opened);
    assert!(run(store.read(&opened)).unwrap().is_none());
    assert!(!probe(&app, &opened));
    assert_eq!(store.live(), [current]);
}

#[test]
fn destroys_both_the_session_held_at_login_and_the_one_an_earlier_callback_opened() {
    let fixture = fixture();
    let store = LiveStore::new();
    let app = strict_app(&fixture, &store);
    let mut browser = StrictBrowser::default();
    browser.keep(&app.complete_login(&fixture));
    let held = browser.session();
    let first = browser.start(&app, &fixture, true);
    let second = browser.start(&app, &fixture, true);

    browser.finish(&app, &first);
    let opened = browser.session();
    browser.finish(&app, &second);
    let current = browser.session();

    assert!(!probe(&app, &held));
    assert!(!probe(&app, &opened));
    assert_eq!(store.live(), [current]);
}

#[test]
fn keeps_track_of_the_newest_session_across_a_sign_in_started_from_another_site() {
    let fixture = fixture();
    let store = LiveStore::new();
    let app = strict_app(&fixture, &store);
    let mut browser = StrictBrowser::default();
    let first = browser.start(&app, &fixture, false);
    let second = browser.start(&app, &fixture, false);
    browser.finish(&app, &first);
    let third = browser.start(&app, &fixture, false);

    browser.finish(&app, &second);
    browser.finish(&app, &third);
    let current = browser.session();

    assert_eq!(store.live(), [current]);
    assert_eq!(browser.login_state(&app), None);
}

#[test]
fn keeps_the_session_an_earlier_callback_opened_when_the_later_callback_fails() {
    let fixture = fixture();
    let store = LiveStore::new();
    let directory = Arc::new(Directory::default());
    let app = App::new(
        fixture
            .bff_with_store(store.clone())
            .cookie(strict_cookie())
            .resolve_user(directory.clone())
            .build()
            .unwrap(),
    );
    let mut browser = StrictBrowser::default();
    let first = browser.start(&app, &fixture, false);
    let second = browser.start(&app, &fixture, false);
    let third = browser.start(&app, &fixture, false);
    browser.finish(&app, &first);
    let opened = browser.session();

    directory.down.store(true, Ordering::SeqCst);
    assert_eq!(
        browser.finish(&app, &second).status(),
        StatusCode::BAD_REQUEST
    );
    assert!(probe(&app, &opened));
    assert_eq!(store.live(), [opened]);

    directory.down.store(false, Ordering::SeqCst);
    browser.finish(&app, &third);
    assert_eq!(store.live(), [browser.session()]);
}

fn refreshing_app(fixture: &Fixture, store: Arc<LiveStore>) -> App {
    App::new(
        fixture
            .bff_with_store(store)
            .cookie(strict_cookie())
            .refresh_skew(Duration::from_secs(60))
            .build()
            .unwrap(),
    )
}

fn call_api(app: &App, browser: &mut StrictBrowser) {
    let response = app.send(browser.request("/api/me", true));
    assert_eq!(response.status(), StatusCode::OK, "{response:?}");
    browser.keep(&response);
}

#[test]
fn follows_the_session_to_the_value_a_refresh_rotates_it_to() {
    let fixture = fixture_with(Duration::from_secs(1));
    let store = LiveStore::rotating(Rotation::Rotate);
    let app = refreshing_app(&fixture, store.clone());
    let mut browser = StrictBrowser::default();
    let first = browser.start(&app, &fixture, false);
    let second = browser.start(&app, &fixture, false);
    browser.finish(&app, &first);
    let opened = browser.session();

    call_api(&app, &mut browser);
    let rotated = browser.session();
    assert_ne!(rotated, opened);

    browser.finish(&app, &second);
    assert!(!probe(&app, &rotated));
    assert_eq!(store.live(), [browser.session()]);
}

#[test]
fn drops_the_recorded_session_when_a_refresh_rotates_it_to_a_value_too_long_to_record() {
    let fixture = fixture_with(Duration::from_secs(1));
    let app = refreshing_app(&fixture, LiveStore::rotating(Rotation::Lengthen));
    let mut browser = StrictBrowser::default();
    let first = browser.start(&app, &fixture, false);
    browser.start(&app, &fixture, false);
    browser.finish(&app, &first);

    call_api(&app, &mut browser);

    assert!(is_hex_64(browser.login_state(&app)));
}

#[test]
fn ignores_a_recorded_session_it_cannot_read_and_completes_the_sign_in() {
    for record in [
        "s".to_owned(),
        "s%%%".to_owned(),
        "s_w".to_owned(),
        format!("s{}", "A".repeat(4096)),
        format!("s{}", base64url("x".repeat(513).as_bytes())),
    ] {
        let fixture = fixture();
        let store = LiveStore::new();
        let app = strict_app(&fixture, &store);
        let mut browser = StrictBrowser::default();
        let pending = browser.start(&app, &fixture, false);
        let name = app.bff.login_state_cookie_name().to_owned();
        let state = browser.cookie(&name).unwrap();
        browser.set(&name, format!("{state}.{record}"));

        assert_eq!(
            browser.finish(&app, &pending).status(),
            StatusCode::FOUND,
            "{record}"
        );
        assert_eq!(store.destroys.load(Ordering::SeqCst), 0, "{record}");
        assert_eq!(store.live(), [browser.session()], "{record}");
    }
}

#[test]
fn destroys_no_recorded_session_in_shared_mode() {
    let fixture = fixture();
    let store = LiveStore::new();
    let app = App::new(
        fixture
            .bff_with_store(store)
            .cookie(strict_cookie())
            .session_mode(SessionMode::Shared)
            .build()
            .unwrap(),
    );
    let planted = sign_in(&app, &fixture);
    let mut browser = StrictBrowser::default();
    let pending = browser.start(&app, &fixture, false);
    let name = app.bff.login_state_cookie_name().to_owned();
    let state = browser.cookie(&name).unwrap();
    browser.set(&name, format!("{state}.s{}", base64url(planted.as_bytes())));

    assert_eq!(browser.finish(&app, &pending).status(), StatusCode::FOUND);
    assert!(probe(&app, &planted));
}

fn login_state_after_two_sign_ins(fixture: &Fixture, bff: Bff) -> (StrictBrowser, App) {
    let app = App::new(bff);
    let mut browser = StrictBrowser::default();
    let first = browser.start(&app, fixture, false);
    browser.start(&app, fixture, false);
    browser.finish(&app, &first);
    (browser, app)
}

fn random_secret() -> Vec<u8> {
    let mut secret = vec![0u8; 32];
    udibo_oauth2::crypto::fill_random(&mut secret);
    secret
}

fn encrypted_store() -> Arc<dyn SessionStore> {
    Arc::new(
        EncryptedCookieSessionStore::builder(random_secret())
            .build()
            .unwrap(),
    )
}

#[test]
fn never_writes_the_session_id_into_the_login_state_cookie_with_encrypted_cookie_session_store() {
    let fixture = fixture();
    let bff = fixture
        .bff_with_store(encrypted_store())
        .cookie(strict_cookie())
        .build()
        .unwrap();
    let (browser, app) = login_state_after_two_sign_ins(&fixture, bff);

    assert!(browser.cookie(SESSION).is_some());
    assert!(is_hex_64(browser.login_state(&app)));
}

#[test]
fn never_writes_the_session_id_into_the_login_state_cookie_when_the_session_cookie_ends_with_the_browser_session()
 {
    let fixture = fixture();
    let bff = fixture
        .bff_with_store(LiveStore::new())
        .cookie(BffCookieOptions {
            max_age: Some(CookieMaxAge::Session),
            ..strict_cookie()
        })
        .build()
        .unwrap();
    let (browser, app) = login_state_after_two_sign_ins(&fixture, bff);

    assert!(browser.cookie(SESSION).is_some());
    assert!(is_hex_64(browser.login_state(&app)));
}

#[test]
fn never_writes_the_session_id_into_the_login_state_cookie_when_the_session_cookie_is_same_site_lax()
 {
    let fixture = fixture();
    let mut cookie = insecure_cookie();
    cookie.cookie.same_site = Some(SameSite::Lax);
    let bff = fixture
        .bff_with_store(LiveStore::new())
        .cookie(cookie)
        .build()
        .unwrap();
    let (browser, app) = login_state_after_two_sign_ins(&fixture, bff);

    assert!(is_hex_64(browser.login_state(&app)));
}

#[test]
fn never_writes_the_session_id_into_the_login_state_cookie_in_shared_mode() {
    let fixture = fixture();
    let bff = fixture
        .bff()
        .session_mode(SessionMode::Shared)
        .build()
        .unwrap();
    let (browser, app) = login_state_after_two_sign_ins(&fixture, bff);

    assert!(is_hex_64(browser.login_state(&app)));
}

fn recording_app(
    fixture: &Fixture,
    store: Arc<dyn SessionStore>,
    edit: impl FnOnce(BffBuilder) -> BffBuilder,
) -> (App, Arc<RecordingStorage>) {
    let storage = RecordingStorage::new();
    let bff = edit(fixture.setup(Setup {
        store: Some(store),
        auth_requests: Some(storage.factory()),
        ..Setup::default()
    }))
    .build()
    .unwrap();
    (App::new(bff), storage)
}

fn login_with_session(app: &App, value: &str) -> Response {
    app.send(Req::get("/auth/login").cookie(&format!("{SESSION}={value}")))
}

#[test]
fn records_only_a_live_session_of_a_stateful_store_in_own_mode() {
    let fixture = fixture();
    let (app, storage) = recording_app(&fixture, LiveStore::new(), |bff| bff);
    let live = sign_in(&app, &fixture);

    login_with_session(&app, &live);
    login_with_session(&app, "not-a-session");
    login_with_session(&app, &"x".repeat(600));

    assert_eq!(storage.replaced_sessions()[1..], [Some(live), None, None]);
}

#[test]
fn records_no_session_for_a_stateless_store_or_in_shared_mode() {
    let fixture = fixture();
    let setups: [(Arc<dyn SessionStore>, SessionMode); 2] = [
        (encrypted_store(), SessionMode::Own),
        (
            Arc::new(udibo_oauth2::bff::MemorySessionStore::new()),
            SessionMode::Shared,
        ),
    ];
    for (store, mode) in setups {
        let (app, storage) = recording_app(&fixture, store, |bff| bff.session_mode(mode));
        let cookie = run(create_test_session(&app.bff, TestSession::default())).unwrap();
        app.send(Req::get("/auth/login").cookie(&cookie));
        assert_eq!(storage.replaced_sessions().last(), Some(&None), "{mode:?}");
    }
}

#[test]
fn leaves_no_session_behind_once_the_replacing_session_signs_out() {
    let fixture = fixture();
    let store = LiveStore::new();
    let app = live_app(&fixture, &store);
    let earlier = sign_in(&app, &fixture);
    let current = session_of(&sign_in_again(
        &app,
        &fixture,
        &earlier,
        "/auth/login?return_to=/switched",
    ));

    let out = app.send(Req::get("/auth/logout").cookie(&format!("{SESSION}={current}")));
    assert_eq!(out.status(), StatusCode::FOUND);

    assert!(store.live().is_empty());
    assert!(!probe(&app, &earlier));
    assert!(!probe(&app, &current));
}

#[test]
fn does_not_revoke_the_replaced_sessions_refresh_token() {
    let fixture = fixture();
    let store = LiveStore::new();
    let app = live_app(&fixture, &store);
    let earlier = sign_in(&app, &fixture);
    let refresh_token = run(store.read(&earlier))
        .unwrap()
        .unwrap()
        .refresh_token
        .unwrap();

    sign_in_again(&app, &fixture, &earlier, "/auth/login");

    assert!(
        run(fixture
            .tokens
            .get_refresh_token(refresh_token.expose_secret()))
        .unwrap()
        .is_some()
    );
}

fn callback_with(app: &App, target: &str, earlier: &str, cookies: &[String]) -> Response {
    app.send(
        Req::get(target)
            .cookie(&format!("{SESSION}={earlier}"))
            .cookies(cookies),
    )
}

#[test]
fn keeps_the_session_when_the_authorization_server_returns_an_error_instead_of_a_code() {
    let fixture = fixture();
    let store = LiveStore::new();
    let app = live_app(&fixture, &store);
    let earlier = sign_in(&app, &fixture);
    let begun = app.begin_login(&fixture, "/auth/login");

    let response = callback_with(
        &app,
        &format!("/auth/callback?error=invalid_request&state={}", begun.state),
        &earlier,
        &begun.cookies,
    );
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    assert!(probe(&app, &earlier));
    assert_eq!(store.live(), [earlier]);
}

#[test]
fn keeps_the_session_when_the_code_exchange_fails() {
    let fixture = fixture();
    let store = LiveStore::new();
    let app = live_app(&fixture, &store);
    let earlier = sign_in(&app, &fixture);
    let begun = app.begin_login(&fixture, "/auth/login");

    let response = callback_with(
        &app,
        &format!("/auth/callback?code=nope&state={}", begun.state),
        &earlier,
        &begun.cookies,
    );
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    assert!(probe(&app, &earlier));
    assert_eq!(store.live(), [earlier]);
}

#[test]
fn keeps_the_session_when_the_callbacks_state_was_not_started_in_this_browser() {
    let fixture = fixture();
    let store = LiveStore::new();
    let app = live_app(&fixture, &store);
    let earlier = sign_in(&app, &fixture);
    let begun = app.begin_login(&fixture, "/auth/login");

    let response = callback_with(&app, &begun.callback_path, &earlier, &[]);
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    assert!(probe(&app, &earlier));
    assert_eq!(store.live(), [earlier]);
}

fn directory_app(fixture: &Fixture, store: &Arc<LiveStore>) -> (App, Arc<Directory>) {
    let directory = Arc::new(Directory::default());
    let app = App::new(
        fixture
            .bff_with_store(store.clone())
            .resolve_user(directory.clone())
            .build()
            .unwrap(),
    );
    (app, directory)
}

#[test]
fn keeps_the_session_when_resolve_user_fails() {
    let fixture = fixture();
    let store = LiveStore::new();
    let (app, directory) = directory_app(&fixture, &store);
    let earlier = sign_in(&app, &fixture);
    directory.down.store(true, Ordering::SeqCst);

    let response = sign_in_again(&app, &fixture, &earlier, "/auth/login");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let text = format!("{:?}{:?}", response.headers(), response.body());
    assert!(!text.contains("hunter2"), "{text}");

    assert!(probe(&app, &earlier));
    assert_eq!(store.live(), [earlier]);
}

#[test]
fn keeps_only_the_earlier_session_when_destroying_it_fails_never_two() {
    let fixture = fixture();
    let store = LiveStore::new();
    let app = live_app(&fixture, &store);
    let earlier = sign_in(&app, &fixture);
    LiveStore::fail(&store.fail_destroy, true);

    let response = sign_in_again(&app, &fixture, &earlier, "/auth/login");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let text = format!("{:?}{:?}", response.headers(), response.body());
    assert!(!text.contains("hunter2"), "{text}");

    assert_eq!(store.live(), [earlier]);
}

#[test]
fn keeps_the_session_held_at_login_when_resolve_user_fails_on_a_cookie_less_callback() {
    let fixture = fixture();
    let store = LiveStore::new();
    let (app, directory) = directory_app(&fixture, &store);
    let earlier = sign_in(&app, &fixture);
    directory.down.store(true, Ordering::SeqCst);

    let response = sign_in_again_without_callback_cookie(&app, &fixture, &earlier, None);
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    assert!(probe(&app, &earlier));
    assert_eq!(store.live(), [earlier]);
}

#[test]
fn keeps_the_session_held_at_login_when_max_age_refuses_a_cookie_less_callback() {
    let fixture = fixture();
    let store = LiveStore::new();
    let app = live_app(&fixture, &store);
    let earlier = sign_in(&app, &fixture);
    let stale_id_token = format!(
        "{}.{}.sig",
        base64url(br#"{"alg":"ES256"}"#),
        base64url(
            serde_json::json!({
                "iss": ISSUER,
                "sub": "user-1",
                "aud": crate::CLIENT_ID,
                "exp": now_seconds() + 3600,
                "auth_time": now_seconds() - 3600,
            })
            .to_string()
            .as_bytes()
        )
    );
    let refusing = App::new(
        fixture
            .setup(Setup {
                client: Some(fixture.id_token_client(Some(stale_id_token))),
                store: Some(store.clone()),
                ..Setup::default()
            })
            .extra_param("max_age", "300")
            .build()
            .unwrap(),
    );
    let login = login_with_session(&refusing, &earlier);
    let callback = fixture.authorize_as(
        &header(&login, LOCATION).unwrap(),
        SignedIn {
            auth_time: Some(now_seconds()),
            reauthenticated: true,
        },
    );
    assert!(query_param(&callback, "code").is_some(), "{callback}");

    let response =
        refusing.send(Req::get(callback.strip_prefix(ISSUER).unwrap()).cookies(&jar(&login)));
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json(&response);
    assert_eq!(body["error"], "login_required");
    assert!(
        body["error_description"]
            .as_str()
            .unwrap()
            .contains("older than the max_age"),
        "{body}"
    );

    assert!(probe(&app, &earlier));
    assert_eq!(store.live(), [earlier]);
}

#[test]
fn never_leaves_two_sessions_when_destroying_the_one_held_at_login_fails() {
    let fixture = fixture();
    let store = LiveStore::new();
    let app = live_app(&fixture, &store);
    let earlier = sign_in(&app, &fixture);
    LiveStore::fail(&store.fail_destroy, true);

    let response = sign_in_again_without_callback_cookie(&app, &fixture, &earlier, None);
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    assert_eq!(store.live(), [earlier]);
}

#[test]
fn does_not_read_or_record_a_session_cookie_longer_than_a_session_id() {
    let fixture = fixture();
    let store = LiveStore::new();
    let (app, storage) = recording_app(&fixture, store.clone(), |bff| bff);

    login_with_session(&app, &"x".repeat(600));

    assert_eq!(store.reads.load(Ordering::SeqCst), 0);
    assert_eq!(storage.replaced_sessions().last(), Some(&None));
}

#[test]
fn records_the_session_it_could_not_read_when_the_store_fails_at_login() {
    let fixture = fixture();
    let store = LiveStore::new();
    let (app, storage) = recording_app(&fixture, store.clone(), |bff| bff);
    LiveStore::fail(&store.fail_read, true);

    let response = login_with_session(&app, "session-id");
    assert_eq!(response.status(), StatusCode::FOUND);

    assert_eq!(
        storage.replaced_sessions().last(),
        Some(&Some("session-id".to_owned()))
    );
}

#[test]
fn leaves_the_browser_signed_out_when_creating_the_replacement_fails() {
    let fixture = fixture();
    let store = LiveStore::new();
    let app = live_app(&fixture, &store);
    let earlier = sign_in(&app, &fixture);
    LiveStore::fail(&store.fail_create, true);

    let response = sign_in_again(&app, &fixture, &earlier, "/auth/login");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let text = format!("{:?}{:?}", response.headers(), response.body());
    assert!(!text.contains("hunter2"), "{text}");

    assert!(!probe(&app, &earlier));
    assert!(store.live().is_empty());
}

#[test]
fn signs_in_when_the_cookie_the_browser_brings_names_no_session() {
    let fixture = fixture();
    let store = LiveStore::new();
    let app = live_app(&fixture, &store);

    let response = sign_in_again(&app, &fixture, "not-a-session", "/auth/login");
    assert_eq!(response.status(), StatusCode::FOUND);
    let current = session_of(&response);

    assert!(probe(&app, &current));
    assert_eq!(store.live(), [current]);
}

#[test]
fn signs_in_over_a_stateless_session_replacing_the_cookie_that_carried_it() {
    let fixture = fixture();
    let app = App::new(fixture.bff_with_store(encrypted_store()).build().unwrap());
    let earlier = sign_in(&app, &fixture);

    let response = sign_in_again(&app, &fixture, &earlier, "/auth/login");
    assert_eq!(response.status(), StatusCode::FOUND);
    let current = session_of(&response);

    assert_ne!(current, earlier);
    assert!(probe(&app, &current));
}

#[test]
fn a_shared_mode_callback_with_an_empty_session_cookie_creates_a_session() {
    let fixture = fixture();
    let app = App::new(
        fixture
            .bff()
            .session_mode(SessionMode::Shared)
            .build()
            .unwrap(),
    );
    let begun = app.begin_login(&fixture, "/auth/login");

    let response = app.send(
        Req::get(&begun.callback_path)
            .cookies(&begun.cookies)
            .cookie(&format!("{SESSION}=")),
    );

    assert_eq!(response.status(), StatusCode::FOUND);
    assert!(cookie_value(&response, SESSION).is_some());
}
