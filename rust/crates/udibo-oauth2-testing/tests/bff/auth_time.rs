//! `describe("ID token auth_time against a pinned max_age (OIDC Core
//! §3.1.3.7)")`. A record whose `max_age` comes back as text cannot be
//! written through Rust's typed record; the case that drops
//! `scopeForwarded` is the record's `None` here.

use std::sync::Arc;

use bytes::Bytes;
use http::StatusCode;
use http::request::Parts;
use serde_json::{Value, json};
use udibo_oauth2::Response;
use udibo_oauth2::bff::{
    AuthRequestStorageFactory, BffBuilder, BffCallbackError, CookieOptions,
    EncryptedCookieAuthRequestStorage, MemoryAuthRequestStorageFactory, OnCallbackError,
};
use udibo_oauth2::client::{
    AuthRequestRecord, AuthRequestStorage, MemoryAuthRequestStorage, RecordedMaxAge,
};
use udibo_oauth2::error::ServiceError;
use udibo_oauth2::services::async_trait;

use crate::{
    App, CLIENT_ID, Fixture, ISSUER, Req, SESSION, Setup, SignedIn, base64url, cookie_value,
    fixture, header, jar, json, now_seconds,
};

fn id_token_with(claims: Value) -> String {
    let mut payload =
        json!({ "iss": ISSUER, "sub": "user-1", "aud": CLIENT_ID, "exp": 4_102_444_800_u64 });
    if let (Some(payload), Some(claims)) = (payload.as_object_mut(), claims.as_object()) {
        payload.extend(claims.clone());
    }
    format!(
        "{}.{}.sig",
        base64url(br#"{"alg":"ES256"}"#),
        base64url(payload.to_string().as_bytes())
    )
}

fn id_token_bff(
    fixture: &Fixture,
    id_token: Option<String>,
    auth_requests: Option<Arc<dyn AuthRequestStorageFactory>>,
    edit: impl FnOnce(BffBuilder) -> BffBuilder,
) -> App {
    App::new(
        edit(fixture.setup(Setup {
            client: Some(fixture.id_token_client(id_token)),
            auth_requests,
            ..Setup::default()
        }))
        .build()
        .unwrap(),
    )
}

fn finish_sign_in(fixture: &Fixture, app: &App) -> Response {
    let login = app.get("/auth/login");
    let callback = fixture.authorize_as(
        &header(&login, http::header::LOCATION).unwrap(),
        SignedIn {
            auth_time: Some(now_seconds()),
            reauthenticated: true,
        },
    );
    assert!(
        crate::query_param(&callback, "code").is_some(),
        "{callback}"
    );
    app.send(Req::get(callback.strip_prefix(ISSUER).unwrap()).cookies(&jar(&login)))
}

fn sign_in(id_token: Option<String>, edit: impl FnOnce(BffBuilder) -> BffBuilder) -> Response {
    let fixture = fixture();
    let app = id_token_bff(&fixture, id_token, None, edit);
    finish_sign_in(&fixture, &app)
}

fn pinned(max_age: &'static str) -> impl FnOnce(BffBuilder) -> BffBuilder {
    move |bff| bff.extra_param("max_age", max_age)
}

fn expect_refused(response: &Response, description: &str) {
    assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{response:?}");
    let body = json(response);
    assert_eq!(body["error"], "login_required", "{body}");
    assert!(
        body["error_description"]
            .as_str()
            .unwrap()
            .contains(description),
        "{body}"
    );
    assert_eq!(cookie_value(response, SESSION), None);
}

fn expect_signed_in(response: &Response) {
    assert_eq!(response.status(), StatusCode::FOUND, "{response:?}");
    assert!(cookie_value(response, SESSION).is_some());
}

fn auth_time_ago(seconds: u64) -> Option<String> {
    Some(id_token_with(
        json!({ "auth_time": now_seconds() - seconds }),
    ))
}

#[test]
fn opens_a_session_when_auth_time_is_within_max_age() {
    expect_signed_in(&sign_in(auth_time_ago(100), pinned("300")));
}

#[test]
fn refuses_an_auth_time_older_than_max_age_plus_the_clock_skew_allowance() {
    expect_refused(
        &sign_in(auth_time_ago(300 + 65), pinned("300")),
        "older than the max_age",
    );
}

#[test]
fn allows_up_to_a_minute_of_clock_skew_past_max_age() {
    expect_signed_in(&sign_in(auth_time_ago(300 + 50), pinned("300")));
}

#[test]
fn refuses_an_id_token_without_auth_time() {
    expect_refused(
        &sign_in(Some(id_token_with(json!({}))), pinned("300")),
        "auth_time",
    );
}

#[test]
fn refuses_a_non_numeric_auth_time() {
    expect_refused(
        &sign_in(
            Some(id_token_with(
                json!({ "auth_time": now_seconds().to_string() }),
            )),
            pinned("300"),
        ),
        "auth_time",
    );
}

#[test]
fn refuses_an_auth_time_more_than_a_minute_in_the_future() {
    expect_refused(
        &sign_in(
            Some(id_token_with(json!({ "auth_time": now_seconds() * 1000 }))),
            pinned("300"),
        ),
        "in the future",
    );
}

#[test]
fn allows_an_auth_time_up_to_a_minute_ahead_of_the_bffs_clock() {
    expect_signed_in(&sign_in(
        Some(id_token_with(json!({ "auth_time": now_seconds() + 50 }))),
        pinned("300"),
    ));
}

#[test]
fn refuses_an_id_token_it_cannot_decode() {
    let response = sign_in(Some("not-a-jwt".to_owned()), pinned("300"));
    assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{response:?}");
    assert_eq!(json(&response)["error"], "invalid_grant");
    assert_eq!(cookie_value(&response, SESSION), None);
}

#[test]
fn reads_a_max_age_pinned_under_another_letter_case() {
    expect_refused(
        &sign_in(auth_time_ago(3600), |bff| bff.extra_param("MAX_AGE", "300")),
        "older than the max_age",
    );
}

#[test]
fn treats_max_age_0_as_a_sign_in_within_the_pending_request_lifetime() {
    expect_signed_in(&sign_in(auth_time_ago(300), pinned("0")));
    expect_refused(
        &sign_in(auth_time_ago(3600), pinned("0")),
        "older than the max_age",
    );
    expect_refused(
        &sign_in(Some(id_token_with(json!({}))), pinned("0")),
        "auth_time",
    );
}

#[derive(Default)]
struct Refused(std::sync::Mutex<Vec<String>>);

#[async_trait]
impl OnCallbackError for Refused {
    async fn on_callback_error(&self, _request: &Parts, error: BffCallbackError) -> Response {
        self.0.lock().unwrap().push(error.error);
        let mut response = Response::new(Bytes::from_static(b"refused"));
        *response.status_mut() = StatusCode::UNAUTHORIZED;
        response
    }
}

#[test]
fn hands_the_refusal_to_on_callback_error_once_as_login_required() {
    let hook = Arc::new(Refused::default());
    let response = sign_in(auth_time_ago(3600), {
        let hook = hook.clone();
        move |bff| bff.extra_param("max_age", "300").on_callback_error(hook)
    });
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(*hook.0.lock().unwrap(), ["login_required"]);
}

#[test]
fn does_not_check_auth_time_when_no_max_age_is_pinned() {
    expect_signed_in(&sign_in(auth_time_ago(86_400), |bff| bff));
}

#[test]
fn opens_a_session_when_the_token_response_carries_no_id_token() {
    expect_signed_in(&sign_in(None, pinned("300")));
}

fn without_max_age(authorize_url: &str) -> String {
    let mut url = url::Url::parse(authorize_url).unwrap();
    let pairs: Vec<(String, String)> = url
        .query_pairs()
        .filter(|(name, _)| name != "max_age")
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect();
    url.query_pairs_mut().clear().extend_pairs(&pairs);
    url.to_string()
}

#[test]
fn refuses_a_missing_id_token_when_the_browser_chooses_the_scope() {
    let fixture = fixture();
    let app = id_token_bff(&fixture, None, None, |bff| {
        bff.scope("openid")
            .forwarded_param("scope")
            .extra_param("max_age", "300")
    });
    let login = app.get("/auth/login?scope=profile");
    let callback = fixture.authorize_as(
        &without_max_age(&header(&login, http::header::LOCATION).unwrap()),
        SignedIn {
            auth_time: Some(now_seconds() - 86_400),
            reauthenticated: false,
        },
    );
    assert!(crate::query_param(&callback, "code").is_some());
    expect_refused(
        &app.send(Req::get(callback.strip_prefix(ISSUER).unwrap()).cookies(&jar(&login))),
        "auth_time",
    );
}

#[test]
fn checks_the_strictest_max_age_when_two_spellings_are_pinned() {
    expect_refused(
        &sign_in(auth_time_ago(3600), |bff| {
            bff.extra_param("MAX_AGE", "86400")
                .extra_param("max_age", "300")
        }),
        "older than the max_age",
    );
}

#[test]
fn refuses_a_pinned_max_age_that_is_not_a_non_negative_integer_at_construction() {
    for value in ["-1", "1.5", "five", " 30", "1e3"] {
        let message = fixture()
            .bff()
            .extra_param("max_age", value)
            .build()
            .unwrap_err()
            .to_string();
        assert!(message.contains("max_age"), "{value}: {message}");
        assert!(
            message.contains(&format!("{value:?}")),
            "{value}: {message}"
        );
    }
}

/// Signs in through `login` and answers the callback on `callback`,
/// without `max_age` on the authorize request.
fn sign_in_across(
    fixture: &Fixture,
    login: &App,
    callback: &App,
    query: &str,
    server_auth_time: u64,
) -> Response {
    let started = login.get(&format!("/auth/login{query}"));
    let location = fixture.authorize_as(
        &without_max_age(&header(&started, http::header::LOCATION).unwrap()),
        SignedIn {
            auth_time: Some(server_auth_time),
            reauthenticated: false,
        },
    );
    assert!(crate::query_param(&location, "code").is_some());
    callback.send(Req::get(location.strip_prefix(ISSUER).unwrap()).cookies(&jar(&started)))
}

const SECRET: &str = "test-secret-at-least-32-bytes-long!!";

fn shared_storages() -> Vec<(&'static str, Arc<dyn AuthRequestStorageFactory>)> {
    let cookie = CookieOptions {
        secure: Some(false),
        ..CookieOptions::default()
    };
    vec![
        (
            "a shared memory store",
            Arc::new(MemoryAuthRequestStorageFactory::new()),
        ),
        (
            "the encrypted auth-request cookie",
            Arc::new(
                EncryptedCookieAuthRequestStorage::builder(SECRET)
                    .cookie(cookie)
                    .build()
                    .unwrap(),
            ),
        ),
    ]
}

#[test]
fn checks_a_max_age_pinned_only_on_the_instance_that_served_the_login() {
    for (name, storage) in shared_storages() {
        let fixture = fixture();
        let login = id_token_bff(&fixture, None, Some(storage.clone()), pinned("300"));
        let callback = id_token_bff(&fixture, auth_time_ago(3600), Some(storage), |bff| bff);
        let response = sign_in_across(&fixture, &login, &callback, "", now_seconds());
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{name}");
        expect_refused(&response, "older than the max_age");
    }
}

#[test]
fn does_not_check_a_sign_in_that_carried_no_max_age_even_when_the_callback_instance_pins_one() {
    for (name, storage) in shared_storages() {
        let fixture = fixture();
        let login = id_token_bff(&fixture, None, Some(storage.clone()), |bff| bff);
        let callback = id_token_bff(&fixture, auth_time_ago(3600), Some(storage), pinned("300"));
        let response = sign_in_across(&fixture, &login, &callback, "", now_seconds());
        assert_eq!(response.status(), StatusCode::FOUND, "{name}");
        expect_signed_in(&response);
    }
}

#[test]
fn checks_the_logins_max_age_rather_than_a_stricter_one_the_callback_instance_pins() {
    let fixture = fixture();
    let storage: Arc<dyn AuthRequestStorageFactory> =
        Arc::new(MemoryAuthRequestStorageFactory::new());
    let login = id_token_bff(&fixture, None, Some(storage.clone()), pinned("86400"));
    let callback = id_token_bff(&fixture, auth_time_ago(3600), Some(storage), pinned("300"));
    expect_signed_in(&sign_in_across(
        &fixture,
        &login,
        &callback,
        "",
        now_seconds(),
    ));
}

#[test]
fn refuses_a_missing_id_token_when_the_login_instance_let_the_browser_choose_the_scope() {
    let fixture = fixture();
    let storage: Arc<dyn AuthRequestStorageFactory> =
        Arc::new(MemoryAuthRequestStorageFactory::new());
    let login = id_token_bff(&fixture, None, Some(storage.clone()), |bff| {
        bff.scope("openid")
            .forwarded_param("scope")
            .extra_param("max_age", "300")
    });
    let callback = id_token_bff(&fixture, None, Some(storage), |bff| bff);
    expect_refused(
        &sign_in_across(
            &fixture,
            &login,
            &callback,
            "?scope=profile",
            now_seconds() - 86_400,
        ),
        "auth_time",
    );
}

#[test]
fn opens_a_session_without_an_id_token_when_the_login_instance_chose_the_scope_itself() {
    let fixture = fixture();
    let storage: Arc<dyn AuthRequestStorageFactory> =
        Arc::new(MemoryAuthRequestStorageFactory::new());
    let login = id_token_bff(&fixture, None, Some(storage.clone()), |bff| {
        bff.scope("profile").extra_param("max_age", "300")
    });
    let callback = id_token_bff(&fixture, None, Some(storage), |bff| {
        bff.scope("openid")
            .forwarded_param("scope")
            .extra_param("max_age", "300")
    });
    expect_signed_in(&sign_in_across(
        &fixture,
        &login,
        &callback,
        "",
        now_seconds(),
    ));
}

/// Memory storage that rewrites each record it is given.
struct Rewriting {
    inner: MemoryAuthRequestStorage,
    rewrite: fn(&mut AuthRequestRecord),
}

#[async_trait]
impl AuthRequestStorage for Rewriting {
    async fn get(&self, state: &str) -> Result<Option<AuthRequestRecord>, ServiceError> {
        self.inner.get(state).await
    }

    async fn set(&self, state: &str, mut value: AuthRequestRecord) -> Result<(), ServiceError> {
        (self.rewrite)(&mut value);
        self.inner.set(state, value).await
    }

    async fn take(&self, state: &str) -> Result<Option<AuthRequestRecord>, ServiceError> {
        self.inner.take(state).await
    }

    async fn delete(&self, state: &str) -> Result<(), ServiceError> {
        self.inner.delete(state).await
    }

    async fn clear(&self) -> Result<(), ServiceError> {
        self.inner.clear().await
    }
}

fn rewriting(rewrite: fn(&mut AuthRequestRecord)) -> Arc<dyn AuthRequestStorageFactory> {
    let storage: Arc<dyn AuthRequestStorage> = Arc::new(Rewriting {
        inner: MemoryAuthRequestStorage::new(),
        rewrite,
    });
    Arc::new(storage)
}

#[test]
fn refuses_a_missing_id_token_when_the_recorded_scope_source_is_missing() {
    let fixture = fixture();
    let storage = rewriting(|record| record.scope_forwarded = None);
    let login = id_token_bff(&fixture, None, Some(storage.clone()), |bff| {
        bff.scope("openid")
            .forwarded_param("scope")
            .extra_param("max_age", "300")
    });
    let callback = id_token_bff(&fixture, None, Some(storage), |bff| bff);
    expect_refused(
        &sign_in_across(
            &fixture,
            &login,
            &callback,
            "?scope=profile",
            now_seconds() - 86_400,
        ),
        "auth_time",
    );
}

fn without_recorded_controls(record: &mut AuthRequestRecord) {
    record.max_age = RecordedMaxAge::NotRecorded;
    record.scope_forwarded = None;
}

#[test]
fn an_unrecorded_max_age_falls_back_to_the_callback_instances_pinned_max_age() {
    let fixture = fixture();
    let storage = rewriting(without_recorded_controls);
    let login = id_token_bff(&fixture, None, Some(storage.clone()), |bff| bff);
    let callback = id_token_bff(&fixture, auth_time_ago(3600), Some(storage), pinned("300"));
    expect_refused(
        &sign_in_across(&fixture, &login, &callback, "", now_seconds()),
        "older than the max_age",
    );
}

#[test]
fn an_unrecorded_scope_source_falls_back_to_the_callback_instances_forwarded_scope() {
    let fixture = fixture();
    let storage = rewriting(without_recorded_controls);
    let login = id_token_bff(&fixture, None, Some(storage.clone()), |bff| {
        bff.scope("profile")
    });
    let callback = id_token_bff(&fixture, None, Some(storage), |bff| {
        bff.scope("openid")
            .forwarded_param("scope")
            .extra_param("max_age", "300")
    });
    expect_refused(
        &sign_in_across(&fixture, &login, &callback, "", now_seconds()),
        "auth_time",
    );
}

#[test]
fn an_unrecorded_max_age_checks_nothing_when_the_callback_instance_pins_none() {
    let fixture = fixture();
    let storage = rewriting(without_recorded_controls);
    let login = id_token_bff(&fixture, None, Some(storage.clone()), pinned("300"));
    let callback = id_token_bff(&fixture, auth_time_ago(3600), Some(storage), |bff| bff);
    expect_signed_in(&sign_in_across(
        &fixture,
        &login,
        &callback,
        "",
        now_seconds(),
    ));
}
