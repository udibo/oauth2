//! `describe("login handler")` and `describe("callback handler")`.

use std::num::NonZeroUsize;
use std::sync::Arc;

use bytes::Bytes;
use http::StatusCode;
use http::header::LOCATION;
use http::request::Parts;
use udibo_oauth2::Response;
use udibo_oauth2::bff::{BffBuilder, BffCallbackError, OnCallbackError};
use udibo_oauth2::client::{AuthRequestStorage, MemoryAuthRequestStorage};
use udibo_oauth2::services::async_trait;

use crate::{
    AUTHORIZE_URL, App, CLIENT_ID, Fixture, Req, SESSION, Setup, cookie_value, fixture, header,
    json, query_param, run,
};

fn storage_app(
    fixture: &Fixture,
    storage: &Arc<MemoryAuthRequestStorage>,
    edit: impl FnOnce(BffBuilder) -> BffBuilder,
) -> App {
    let storage: Arc<dyn AuthRequestStorage> = storage.clone();
    App::new(
        edit(fixture.setup(Setup {
            auth_requests: Some(Arc::new(storage)),
            ..Setup::default()
        }))
        .build()
        .unwrap(),
    )
}

fn start_login(app: &App, target: &str) -> String {
    let response = app.get(target);
    assert_eq!(response.status(), StatusCode::FOUND);
    query_param(&header(&response, LOCATION).unwrap(), "state").unwrap()
}

fn stored_return_to(storage: &MemoryAuthRequestStorage, state: &str) -> Option<String> {
    run(storage.get(state))
        .unwrap()
        .and_then(|record| record.return_to)
}

#[test]
fn keeps_the_in_memory_auth_request_store_at_its_cap_under_a_burst_of_anonymous_starts() {
    let fixture = fixture();
    let storage = Arc::new(MemoryAuthRequestStorage::new().with_max_entries(NonZeroUsize::new(5)));
    let app = storage_app(&fixture, &storage, |bff| bff);
    let states: Vec<String> = (0..20)
        .map(|_| start_login(&app, "/auth/login?return_to=/dashboard"))
        .collect();
    let live: Vec<&String> = states
        .iter()
        .filter(|state| run(storage.get(state)).unwrap().is_some())
        .collect();
    assert_eq!(live, states[15..].iter().collect::<Vec<_>>());
}

#[test]
fn stores_default_return_to_instead_of_a_return_to_longer_than_2048_characters() {
    let fixture = fixture();
    let storage = Arc::new(MemoryAuthRequestStorage::new());
    let app = storage_app(&fixture, &storage, |bff| bff);
    let long_path = format!("/{}", "a".repeat(12 * 1024));
    let state = start_login(&app, &format!("/auth/login?return_to={long_path}"));
    assert_eq!(stored_return_to(&storage, &state).as_deref(), Some("/home"));
}

#[test]
fn honours_a_configured_max_return_to_length_at_login() {
    let fixture = fixture();
    let storage = Arc::new(MemoryAuthRequestStorage::new());
    let app = storage_app(&fixture, &storage, |bff| bff.max_return_to_length(Some(10)));
    let kept = start_login(&app, "/auth/login?return_to=/dashboard");
    let dropped = start_login(&app, "/auth/login?return_to=/dashboard/x");
    assert_eq!(
        stored_return_to(&storage, &kept).as_deref(),
        Some("/dashboard")
    );
    assert_eq!(
        stored_return_to(&storage, &dropped).as_deref(),
        Some("/home")
    );
}

#[test]
fn refuses_a_zero_max_return_to_length() {
    let error = fixture()
        .bff()
        .max_return_to_length(Some(0))
        .build()
        .unwrap_err();
    assert!(
        error.to_string().contains("max_return_to_length"),
        "{error}"
    );
}

#[test]
fn forwards_prompt_none_once_forwarded_params_names_prompt() {
    let app = App::new(fixture().bff().forwarded_param("prompt").build().unwrap());
    let response = app.get("/auth/login?prompt=none&return_to=/x");
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        query_param(&header(&response, LOCATION).unwrap(), "prompt").as_deref(),
        Some("none")
    );
}

#[test]
fn redirects_to_the_authorize_endpoint_with_pkce_and_return_to_preserved() {
    let app = App::new(fixture().bff().build().unwrap());
    let response = app.get("/auth/login?return_to=/dashboard");
    assert_eq!(response.status(), StatusCode::FOUND);
    let location = header(&response, LOCATION).unwrap();
    let url = url::Url::parse(&location).unwrap();
    assert_eq!(
        format!("{}{}", url.origin().ascii_serialization(), url.path()),
        AUTHORIZE_URL
    );
    assert_eq!(
        query_param(&location, "response_type").as_deref(),
        Some("code")
    );
    assert_eq!(
        query_param(&location, "client_id").as_deref(),
        Some(CLIENT_ID)
    );
    assert_eq!(
        query_param(&location, "code_challenge_method").as_deref(),
        Some("S256")
    );
    assert!(query_param(&location, "state").is_some());
    assert!(query_param(&location, "code_challenge").is_some());
}

#[test]
fn exchanges_the_code_sets_a_session_cookie_and_redirects_to_return_to() {
    let fixture = fixture();
    let app = App::new(fixture.bff().build().unwrap());
    let response = app.complete_login_with(&fixture, "/auth/login?return_to=/welcome", |r| r);
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(header(&response, LOCATION).as_deref(), Some("/welcome"));
    assert!(cookie_value(&response, SESSION).is_some());
}

#[test]
fn falls_back_to_default_return_to_when_the_authorize_request_did_not_carry_one() {
    let fixture = fixture();
    let app = App::new(fixture.bff().build().unwrap());
    let response = app.complete_login(&fixture);
    assert_eq!(header(&response, LOCATION).as_deref(), Some("/home"));
}

#[test]
fn returns_a_json_error_when_the_callback_url_carries_an_error() {
    let app = App::new(fixture().bff().build().unwrap());
    let response = app.get("/auth/callback?error=access_denied&error_description=nope&state=x");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json(&response)["error"], "access_denied");
}

#[derive(Default)]
struct RecordAndAnswer(std::sync::Mutex<Vec<(String, String)>>);

#[async_trait]
impl OnCallbackError for RecordAndAnswer {
    async fn on_callback_error(&self, _request: &Parts, error: BffCallbackError) -> Response {
        self.0
            .lock()
            .unwrap()
            .push((error.error.clone(), error.error_description.clone()));
        let body = serde_json::json!({
            "error": error.error,
            "error_description": error.error_description,
        });
        let mut response = Response::new(Bytes::from(body.to_string()));
        *response.status_mut() = StatusCode::BAD_REQUEST;
        response
    }
}

const REFUSED: &str = "the authorization server refused the sign-in";

#[test]
fn answers_a_callback_error_with_a_fixed_description_never_the_authorization_servers_text() {
    let hook = Arc::new(RecordAndAnswer::default());
    let hooked = App::new(
        fixture()
            .bff()
            .on_callback_error(hook.clone())
            .build()
            .unwrap(),
    );
    let plain = App::new(fixture().bff().build().unwrap());
    for app in [&hooked, &plain] {
        let response = app.get(
            "/auth/callback?error=access_denied&error_description=%3Cb%3Ecall%20555%3C%2Fb%3E\
             &error_uri=https%3A%2F%2Fevil.example&state=x",
        );
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let text = String::from_utf8_lossy(response.body()).into_owned();
        assert_eq!(
            json(&response),
            serde_json::json!({"error": "access_denied", "error_description": REFUSED})
        );
        assert!(!text.contains("555"), "{text}");
        assert!(!text.contains("evil.example"), "{text}");
    }
    assert_eq!(
        *hook.0.lock().unwrap(),
        [("access_denied".to_owned(), REFUSED.to_owned())]
    );
}

#[test]
fn answers_an_error_code_an_authorization_response_cannot_carry_as_invalid_request() {
    let app = App::new(fixture().bff().build().unwrap());
    let response = app.get("/auth/callback?error=call_555_now&state=x");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        json(&response),
        serde_json::json!({"error": "invalid_request", "error_description": REFUSED})
    );
}

#[test]
fn passes_on_every_authorization_response_error() {
    let app = App::new(fixture().bff().build().unwrap());
    for code in [
        "invalid_request",
        "unauthorized_client",
        "access_denied",
        "unsupported_response_type",
        "invalid_scope",
        "server_error",
        "temporarily_unavailable",
        "invalid_target",
        "interaction_required",
        "login_required",
        "account_selection_required",
        "consent_required",
        "invalid_request_uri",
        "invalid_request_object",
        "request_not_supported",
        "request_uri_not_supported",
        "registration_not_supported",
    ] {
        let response = app.get(&format!("/auth/callback?error={code}&state=x"));
        assert_eq!(json(&response)["error"], code);
    }
}

#[test]
fn returns_a_400_when_the_code_exchange_fails() {
    let fixture = fixture();
    let app = App::new(fixture.bff().build().unwrap());
    let begun = app.begin_login(&fixture, "/auth/login");
    let response = app.send(
        Req::get(&format!("/auth/callback?code=nope&state={}", begun.state))
            .cookies(&begun.cookies),
    );
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json(&response)["error"], "invalid_grant");
}

#[derive(Default)]
struct RedirectToSignIn(std::sync::Mutex<Vec<String>>);

#[async_trait]
impl OnCallbackError for RedirectToSignIn {
    async fn on_callback_error(&self, _request: &Parts, error: BffCallbackError) -> Response {
        self.0.lock().unwrap().push(error.error.clone());
        let mut response = Response::new(Bytes::new());
        *response.status_mut() = StatusCode::FOUND;
        response.headers_mut().insert(
            LOCATION,
            format!("/sign-in?error={}", error.error).parse().unwrap(),
        );
        response
    }
}

#[test]
fn routes_callback_failures_through_on_callback_error_when_provided() {
    let fixture = fixture();
    let hook = Arc::new(RedirectToSignIn::default());
    let app = App::new(
        fixture
            .bff()
            .on_callback_error(hook.clone())
            .build()
            .unwrap(),
    );

    let begun = app.begin_login(&fixture, "/auth/login");
    let grant = app.send(
        Req::get(&format!("/auth/callback?code=nope&state={}", begun.state))
            .cookies(&begun.cookies),
    );
    assert_eq!(grant.status(), StatusCode::FOUND);
    assert_eq!(
        header(&grant, LOCATION).as_deref(),
        Some("/sign-in?error=invalid_grant")
    );
    let idp = app.get("/auth/callback?error=access_denied&state=x");
    assert_eq!(
        header(&idp, LOCATION).as_deref(),
        Some("/sign-in?error=access_denied")
    );
    let missing = app.get("/auth/callback");
    assert_eq!(
        header(&missing, LOCATION).as_deref(),
        Some("/sign-in?error=invalid_request")
    );
    assert_eq!(
        *hook.0.lock().unwrap(),
        ["invalid_grant", "access_denied", "invalid_request"]
    );
}

#[test]
fn ignores_an_external_return_to_and_falls_back() {
    let fixture = fixture();
    let app = App::new(fixture.bff().build().unwrap());
    let response = app.complete_login_with(
        &fixture,
        "/auth/login?return_to=https%3A%2F%2Fevil.example%2Fx",
        |r| r,
    );
    assert_eq!(header(&response, LOCATION).as_deref(), Some("/home"));
}

#[test]
fn re_checks_the_stored_return_to_at_the_callback() {
    for return_to in ["https://evil.example/x", "/dashboard/x"] {
        let fixture = fixture();
        let storage = Arc::new(MemoryAuthRequestStorage::new());
        let app = storage_app(&fixture, &storage, |bff| bff.max_return_to_length(Some(10)));
        let begun = app.begin_login(&fixture, "/auth/login");
        let mut record = run(storage.get(&begun.state)).unwrap().unwrap();
        record.return_to = Some(return_to.to_owned());
        run(storage.set(&begun.state, record)).unwrap();

        let response = app.send(Req::get(&begun.callback_path).cookies(&begun.cookies));
        assert_eq!(response.status(), StatusCode::FOUND, "{return_to}");
        assert_eq!(
            header(&response, LOCATION).as_deref(),
            Some("/home"),
            "{return_to}"
        );
    }
}

#[test]
fn fails_a_callback_whose_pending_sign_in_a_burst_of_starts_evicted() {
    let fixture = fixture();
    let storage = Arc::new(MemoryAuthRequestStorage::new().with_max_entries(NonZeroUsize::new(3)));
    let app = storage_app(&fixture, &storage, |bff| bff);
    let begun = app.begin_login(&fixture, "/auth/login");
    for _ in 0..3 {
        app.get("/auth/login");
    }
    assert!(run(storage.get(&begun.state)).unwrap().is_none());

    let response = app.send(Req::get(&begun.callback_path).cookies(&begun.cookies));
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json(&response)["error"], "invalid_grant");
    assert_eq!(cookie_value(&response, SESSION), None);
}
