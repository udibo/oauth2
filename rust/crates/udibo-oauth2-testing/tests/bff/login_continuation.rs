//! `describe("MemoryAuthRequestStorageFactory")` and
//! `describe("loginContinuation")`. A factory that returns no storage
//! cannot be written in Rust.

use std::num::NonZeroUsize;
use std::sync::Arc;

use http::StatusCode;
use http::header::LOCATION;
use udibo_oauth2::bff::{BffPaths, MemoryAuthRequestStorageFactory};
use udibo_oauth2::client::MemoryAuthRequestStorage;

use crate::{App, Req, SESSION, Setup, cookie_value, fixture, header};

#[test]
fn completes_a_sign_in_on_the_instance_that_started_it() {
    let fixture = fixture();
    let app = App::new(
        fixture
            .setup(Setup {
                auth_requests: Some(Arc::new(MemoryAuthRequestStorageFactory::new())),
                ..Setup::default()
            })
            .build()
            .unwrap(),
    );
    let response =
        app.complete_login_with(&fixture, "/auth/login?return_to=/dashboard", |request| {
            request
        });
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(header(&response, LOCATION).as_deref(), Some("/dashboard"));
    assert!(cookie_value(&response, SESSION).is_some());
}

#[test]
fn holds_at_most_max_entries_pending_sign_ins() {
    let fixture = fixture();
    let storage = MemoryAuthRequestStorage::new().with_max_entries(NonZeroUsize::new(1));
    let app = App::new(
        fixture
            .setup(Setup {
                auth_requests: Some(Arc::new(MemoryAuthRequestStorageFactory::with_storage(
                    storage,
                ))),
                ..Setup::default()
            })
            .build()
            .unwrap(),
    );
    let evicted = app.begin_login(&fixture, "/auth/login");
    let kept = app.begin_login(&fixture, "/auth/login");

    let evicted_response = app.send(
        Req::get(&evicted.callback_path)
            .cookies(&evicted.cookies)
            .cookies(&kept.cookies),
    );
    assert_eq!(evicted_response.status(), StatusCode::BAD_REQUEST);
    let kept_response = app.send(Req::get(&kept.callback_path).cookies(&kept.cookies));
    assert_eq!(kept_response.status(), StatusCode::FOUND);
}

#[test]
fn resumes_an_in_flight_authorize_url_unchanged() {
    let bff = fixture().bff().build().unwrap();
    let authorize_url = "/authorize?response_type=code&client_id=bff-client&state=abc";
    assert_eq!(bff.login_continuation(Some(authorize_url)), authorize_url);
}

#[test]
fn starts_a_fresh_login_for_a_normal_path() {
    let bff = fixture().bff().build().unwrap();
    assert_eq!(
        bff.login_continuation(Some("/dashboard")),
        "/auth/login?return_to=%2Fdashboard"
    );
}

#[test]
fn falls_back_to_default_return_to_when_return_to_is_missing() {
    let bff = fixture().bff().build().unwrap();
    assert_eq!(
        bff.login_continuation(None),
        "/auth/login?return_to=%2Fhome"
    );
}

#[test]
fn guards_against_open_redirects() {
    let bff = fixture().bff().build().unwrap();
    for evil in ["https://evil.example/x", "//evil.example", "/\\e"] {
        assert_eq!(
            bff.login_continuation(Some(evil)),
            "/auth/login?return_to=%2Fhome",
            "{evil}"
        );
    }
}

#[test]
fn matches_the_authorize_path_exactly_not_by_prefix() {
    let bff = fixture().bff().build().unwrap();
    assert_eq!(
        bff.login_continuation(Some("/authorized-devices")),
        "/auth/login?return_to=%2Fauthorized-devices"
    );
}

#[test]
fn falls_back_to_default_return_to_for_a_return_to_past_max_return_to_length() {
    let bff = fixture()
        .bff()
        .max_return_to_length(Some(5))
        .build()
        .unwrap();
    assert_eq!(
        bff.login_continuation(Some("/dashboard")),
        "/auth/login?return_to=%2Fhome"
    );
}

#[test]
fn honors_a_custom_login_path() {
    let bff = fixture()
        .bff()
        .paths(BffPaths {
            login: "/auth/signin".to_owned(),
            ..BffPaths::default()
        })
        .build()
        .unwrap();
    assert_eq!(
        bff.login_continuation(Some("/x")),
        "/auth/signin?return_to=%2Fx"
    );
}
