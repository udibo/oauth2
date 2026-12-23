//! `describe("extra authorize parameters")`. The cases that mutate an
//! options object after construction have no Rust form: the builder owns
//! its values.

use std::sync::Arc;

use http::StatusCode;
use http::header::LOCATION;
use udibo_oauth2::bff::{BffBuilder, BffConfigError};
use udibo_oauth2::client::{
    AuthRequestStorage, AuthorizationServerEndpoints, DirectClient, DirectClientOptions,
    MemoryAuthRequestStorage,
};

use crate::{
    App, BASE_AUTHORIZE_PARAMS, REDIRECT_URI, RESERVED_AUTHORIZE_PARAMS, Req, SESSION, Setup,
    cookie_value, fixture, header, run,
};

fn authorize_url(app: &App, target: &str) -> url::Url {
    let response = app.get(target);
    assert_eq!(response.status(), StatusCode::FOUND, "{response:?}");
    url::Url::parse(&header(&response, LOCATION).unwrap()).unwrap()
}

fn names(url: &url::Url) -> Vec<String> {
    let mut names: Vec<String> = url
        .query_pairs()
        .map(|(name, _)| name.into_owned())
        .collect();
    names.sort();
    names
}

fn all(url: &url::Url, name: &str) -> Vec<String> {
    url.query_pairs()
        .filter(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
        .collect()
}

fn base_with(extra: &[&str]) -> Vec<String> {
    let mut names: Vec<String> = BASE_AUTHORIZE_PARAMS
        .iter()
        .chain(extra)
        .map(|name| (*name).to_owned())
        .collect();
    names.sort();
    names
}

fn app(edit: impl FnOnce(BffBuilder) -> BffBuilder) -> App {
    App::new(edit(fixture().bff()).build().unwrap())
}

fn refused(edit: impl FnOnce(BffBuilder) -> BffBuilder) -> String {
    let error = edit(fixture().bff()).build().unwrap_err();
    error.to_string()
}

#[test]
fn sends_only_the_clients_own_parameters_when_neither_option_is_set() {
    let url = authorize_url(&app(|bff| bff), "/auth/login");
    assert_eq!(names(&url), base_with(&[]));
}

#[test]
fn adds_a_configured_extra_param_to_the_authorize_request() {
    let url = authorize_url(
        &app(|bff| bff.extra_param("organization", "acme")),
        "/auth/login",
    );
    assert_eq!(all(&url, "organization"), ["acme"]);
    assert_eq!(names(&url), base_with(&["organization"]));
}

#[test]
fn keeps_a_configured_extra_param_out_of_the_browsers_reach() {
    let url = authorize_url(
        &app(|bff| bff.extra_param("organization", "acme")),
        "/auth/login?organization=evil",
    );
    assert_eq!(all(&url, "organization"), ["acme"]);
}

#[test]
fn drops_a_query_parameter_no_option_named() {
    let url = authorize_url(&app(|bff| bff), "/auth/login?organization=acme");
    assert_eq!(names(&url), base_with(&[]));
}

#[test]
fn drops_a_query_parameter_when_a_different_name_is_forwarded() {
    let url = authorize_url(
        &app(|bff| bff.forwarded_param("ui_locales")),
        "/auth/login?organization=acme",
    );
    assert_eq!(names(&url), base_with(&[]));
}

#[test]
fn forwards_a_query_parameter_forwarded_params_names() {
    let url = authorize_url(
        &app(|bff| bff.forwarded_param("organization")),
        "/auth/login?organization=acme",
    );
    assert_eq!(all(&url, "organization"), ["acme"]);
    assert_eq!(names(&url), base_with(&["organization"]));
}

#[test]
fn omits_a_forwarded_parameter_the_request_did_not_carry() {
    let url = authorize_url(
        &app(|bff| bff.forwarded_param("organization")),
        "/auth/login?return_to=/dashboard",
    );
    assert_eq!(names(&url), base_with(&[]));
}

#[test]
fn sends_one_value_for_a_forwarded_parameter_the_request_repeats() {
    let url = authorize_url(
        &app(|bff| bff.forwarded_param("organization")),
        "/auth/login?organization=acme&organization=evil",
    );
    assert_eq!(all(&url, "organization"), ["acme"]);
}

#[test]
fn reads_a_forwarded_parameter_from_the_query_string_not_a_post_body() {
    let app = app(|bff| bff.forwarded_param("organization"));
    let response = app.send(Req::post("/auth/login").form("organization=acme"));
    assert_eq!(response.status(), StatusCode::FOUND);
    let url = url::Url::parse(&header(&response, LOCATION).unwrap()).unwrap();
    assert_eq!(names(&url), base_with(&[]));
}

#[test]
fn percent_encodes_a_forwarded_value_instead_of_breaking_the_location_header() {
    let app = app(|bff| bff.forwarded_param("organization"));
    let injection = "acme\r\nX-Injected: 1";
    let encoded: String = url::form_urlencoded::byte_serialize(injection.as_bytes()).collect();
    let response = app.get(&format!("/auth/login?organization={encoded}"));
    assert_eq!(response.status(), StatusCode::FOUND);
    let location = header(&response, LOCATION).unwrap();
    assert!(!location.contains('\r') && !location.contains('\n'));
    assert!(response.headers().get("x-injected").is_none());
    let url = url::Url::parse(&location).unwrap();
    assert_eq!(all(&url, "organization"), [injection]);
}

#[test]
fn completes_the_sign_in_the_extra_parameters_rode_along_with() {
    let fixture = fixture();
    let app = App::new(
        fixture
            .bff()
            .extra_param("ui_locales", "en")
            .forwarded_param("organization")
            .build()
            .unwrap(),
    );
    let response = app.complete_login_with(
        &fixture,
        "/auth/login?organization=acme&return_to=/welcome",
        |request| request,
    );
    assert_eq!(header(&response, LOCATION).as_deref(), Some("/welcome"));
    assert!(cookie_value(&response, SESSION).is_some());
}

fn long_in_app_path() -> String {
    format!("/reports?q={}", "a".repeat(2990))
}

fn lands_on(edit: impl FnOnce(BffBuilder) -> BffBuilder, login: &str) -> Option<String> {
    let fixture = fixture();
    let app = App::new(edit(fixture.bff()).build().unwrap());
    let response = app.complete_login_with(&fixture, login, |request| request);
    header(&response, LOCATION)
}

fn encoded(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

#[test]
fn lands_on_a_long_in_app_return_to_under_a_raised_max_return_to_length() {
    let path = long_in_app_path();
    assert_eq!(path.len(), 3001);
    assert_eq!(
        lands_on(
            |bff| bff.max_return_to_length(Some(4096)),
            &format!("/auth/login?return_to={}", encoded(&path))
        ),
        Some(path)
    );
}

#[test]
fn lands_on_a_long_in_app_return_to_when_max_return_to_length_is_unbounded() {
    let path = long_in_app_path();
    assert_eq!(
        lands_on(
            |bff| bff.max_return_to_length(None),
            &format!("/auth/login?return_to={}", encoded(&path))
        ),
        Some(path)
    );
}

#[test]
fn lands_on_an_absolute_default_return_to_when_the_browser_names_none() {
    assert_eq!(
        lands_on(
            |bff| bff.default_return_to("https://app.example.com/welcome"),
            "/auth/login"
        )
        .as_deref(),
        Some("https://app.example.com/welcome")
    );
}

#[test]
fn refuses_browser_chosen_authentication_controls() {
    for name in ["acr_values", "ACR_VALUES", "max_age", "MAX_AGE"] {
        let message = refused(|bff| bff.forwarded_param(name));
        assert!(
            message.contains("authentication control"),
            "{name}: {message}"
        );
    }
}

#[test]
fn keeps_authentication_controls_server_pinned_despite_browser_overrides() {
    let url = authorize_url(
        &app(|bff| {
            bff.extra_param("acr_values", "mfa")
                .extra_param("max_age", "0")
        }),
        "/auth/login?acr_values=single&max_age=9999",
    );
    assert_eq!(all(&url, "acr_values"), ["mfa"]);
    assert_eq!(all(&url, "max_age"), ["0"]);
}

#[test]
fn refuses_each_reserved_name_in_either_option() {
    for reserved in RESERVED_AUTHORIZE_PARAMS {
        let message = refused(|bff| bff.extra_param(reserved, "x"));
        assert!(
            message.contains(&format!(
                "extra_params may not name the authorize parameter {reserved:?}"
            )),
            "{message}"
        );
        let message = refused(|bff| bff.forwarded_param(reserved));
        assert!(
            message.contains(&format!(
                "forwarded_params may not name the authorize parameter {reserved:?}"
            )),
            "{message}"
        );
    }
}

#[test]
fn matches_a_reserved_name_whatever_its_case() {
    let message = refused(|bff| bff.forwarded_param("Redirect_URI"));
    assert!(
        message.contains("forwarded_params may not name the authorize parameter \"Redirect_URI\""),
        "{message}"
    );
    let message = refused(|bff| bff.extra_param("CODE_CHALLENGE_METHOD", "plain"));
    assert!(
        message.contains("may not name the authorize parameter"),
        "{message}"
    );
}

#[test]
fn refuses_a_blank_parameter_name() {
    let message = refused(|bff| bff.extra_param("", "x"));
    assert!(
        message.contains("extra_params may not use \"\" as an authorize-parameter name"),
        "{message}"
    );
    let message = refused(|bff| bff.forwarded_param("  "));
    assert!(
        message.contains("forwarded_params may not use \"  \" as an authorize-parameter name"),
        "{message}"
    );
}

#[test]
fn refuses_a_reserved_name_padded_with_whitespace() {
    for padded in [" state", "state\n", "STATE\t", "redirect_uri "] {
        let message = refused(|bff| bff.forwarded_param(padded));
        assert!(
            message.contains(&format!(
                "forwarded_params may not use {padded:?} as an authorize-parameter name"
            )),
            "{message}"
        );
    }
}

#[test]
fn refuses_at_construction_a_name_the_client_would_refuse_at_sign_in() {
    for name in ["a.b", "redirect.uri", "x y", "a[b]", "café", "a+b"] {
        let message = refused(|bff| bff.extra_param(name, "x"));
        assert!(
            message.contains(&format!(
                "extra_params may not use {name:?} as an authorize-parameter name"
            )),
            "{message}"
        );
        let message = refused(|bff| bff.forwarded_param(name));
        assert!(
            message.contains(&format!(
                "forwarded_params may not use {name:?} as an authorize-parameter name"
            )),
            "{message}"
        );
    }
}

#[test]
fn accepts_every_name_the_client_accepts_and_refuses_every_other_but_scope() {
    let fixture = fixture();
    for name in [
        "organization",
        "ui_locales",
        "login-hint",
        "__proto__",
        "prompt",
        "Scope",
        "Nonce",
        "REQUEST_URI",
        "a.b",
        " state",
        "",
        "tab\tname",
    ] {
        let client_refuses = DirectClient::new(
            DirectClientOptions::new("parity", fixture.http.clone())
                .with_expected_issuer(crate::ISSUER)
                .with_endpoints(
                    AuthorizationServerEndpoints::new()
                        .with_jwks(crate::JWKS_URL)
                        .with_token("https://auth.example.com/token"),
                )
                .with_authorization_param(name, "x"),
        )
        .is_err();
        let bff_refuses = fixture.bff().forwarded_param(name).build().is_err();
        let expected = if name.eq_ignore_ascii_case("scope") {
            false
        } else {
            client_refuses
        };
        assert_eq!(
            bff_refuses, expected,
            "Bff and DirectClient disagree on {name:?}"
        );
    }
}

#[test]
fn refuses_a_padded_name_that_is_not_reserved_at_all() {
    let message = refused(|bff| bff.forwarded_param(" organization"));
    assert!(
        message.contains(
            "forwarded_params may not use \" organization\" as an authorize-parameter name"
        ),
        "{message}"
    );
}

#[test]
fn refuses_a_name_that_is_both_pinned_and_forwarded() {
    let message = refused(|bff| {
        bff.extra_param("organization", "acme")
            .forwarded_param("organization")
    });
    assert!(
        message.contains(
            "forwarded_params may not list \"organization\" while extra_params sets \"organization\""
        ),
        "{message}"
    );
}

#[test]
fn refuses_a_forwarded_name_that_only_differs_in_case_from_a_pinned_one() {
    let error = fixture()
        .bff()
        .extra_param("organization", "acme")
        .forwarded_param("Organization")
        .build()
        .unwrap_err();
    assert!(matches!(error, BffConfigError::AuthorizeParam { .. }));
    assert!(
        error.to_string().contains(
            "forwarded_params may not list \"Organization\" while extra_params sets \"organization\""
        ),
        "{error}"
    );
}

#[test]
fn does_not_carry_one_requests_forwarded_value_into_the_next() {
    let app = app(|bff| bff.forwarded_param("organization"));
    let attacker = authorize_url(&app, "/auth/login?organization=attacker-org");
    assert_eq!(all(&attacker, "organization"), ["attacker-org"]);
    let victim = authorize_url(&app, "/auth/login");
    assert!(all(&victim, "organization").is_empty());
    assert_eq!(names(&victim), base_with(&[]));
}

#[test]
fn gives_a_second_request_its_own_value_for_the_same_forwarded_name() {
    let app = app(|bff| bff.forwarded_param("organization"));
    let first = authorize_url(&app, "/auth/login?organization=first");
    assert_eq!(all(&first, "organization"), ["first"]);
    let second = authorize_url(&app, "/auth/login?organization=second");
    assert_eq!(all(&second, "organization"), ["second"]);
    assert_eq!(names(&second), base_with(&["organization"]));
}

#[test]
fn keeps_concurrent_sign_ins_forwarded_values_apart() {
    let app = app(|bff| bff.forwarded_param("organization"));
    let (alice, bob) = run(futures_util::future::join(
        app.handle(Req::get("/auth/login?organization=alice-org").build()),
        app.handle(Req::get("/auth/login?organization=bob-org").build()),
    ));
    let alice = url::Url::parse(&header(&alice, LOCATION).unwrap()).unwrap();
    let bob = url::Url::parse(&header(&bob, LOCATION).unwrap()).unwrap();
    assert_eq!(all(&alice, "organization"), ["alice-org"]);
    assert_eq!(all(&bob, "organization"), ["bob-org"]);
}

#[test]
fn forwards_names_javascript_treats_as_object_properties() {
    let url = authorize_url(
        &app(|bff| bff.forwarded_param("toString")),
        "/auth/login?toString=ok",
    );
    assert_eq!(all(&url, "toString"), ["ok"]);
    let url = authorize_url(
        &app(|bff| bff.forwarded_param("__proto__")),
        "/auth/login?__proto__=configured",
    );
    assert_eq!(all(&url, "__proto__"), ["configured"]);
    let url = authorize_url(
        &app(|bff| bff.extra_param("__proto__", "configured")),
        "/auth/login?__proto__=untrusted",
    );
    assert_eq!(all(&url, "__proto__"), ["configured"]);
}

#[test]
fn ignores_a_scope_the_browser_puts_on_the_login_url() {
    let url = authorize_url(
        &app(|bff| bff.scope("openid profile")),
        "/auth/login?scope=openid+admin",
    );
    assert_eq!(all(&url, "scope"), ["openid profile"]);
}

#[test]
fn requests_no_scope_when_the_browser_asks_for_one_and_none_is_configured() {
    let url = authorize_url(&app(|bff| bff), "/auth/login?scope=admin");
    assert_eq!(names(&url), base_with(&[]));
}

#[test]
fn ignores_a_prompt_the_browser_puts_on_the_login_url() {
    let url = authorize_url(&app(|bff| bff), "/auth/login?prompt=none");
    assert!(all(&url, "prompt").is_empty());
    assert_eq!(names(&url), base_with(&[]));
}

#[test]
fn sends_the_configured_scope_when_the_browser_asks_for_none() {
    let url = authorize_url(
        &app(|bff| bff.scope("openid profile")),
        "/auth/login?return_to=/dashboard",
    );
    assert_eq!(all(&url, "scope"), ["openid profile"]);
}

#[test]
fn forwards_a_scope_when_forwarded_params_names_it() {
    let url = authorize_url(
        &app(|bff| bff.scope("openid profile").forwarded_param("scope")),
        "/auth/login?scope=openid+email",
    );
    assert_eq!(all(&url, "scope"), ["openid email"]);
    assert_eq!(names(&url), base_with(&["scope"]));
}

#[test]
fn falls_back_to_the_configured_scope_when_a_forwarding_request_omits_it() {
    let url = authorize_url(
        &app(|bff| bff.scope("openid profile").forwarded_param("scope")),
        "/auth/login?return_to=/dashboard",
    );
    assert_eq!(all(&url, "scope"), ["openid profile"]);
}

#[test]
fn keeps_the_configured_scope_when_a_forwarding_request_sends_an_empty_scope() {
    let url = authorize_url(
        &app(|bff| bff.scope("openid profile").forwarded_param("scope")),
        "/auth/login?scope=",
    );
    assert_eq!(all(&url, "scope"), ["openid profile"]);
    assert_eq!(names(&url), base_with(&["scope"]));
}

fn recorded_scope(login: &str) -> Option<String> {
    let fixture = fixture();
    let storage: Arc<dyn AuthRequestStorage> = Arc::new(MemoryAuthRequestStorage::new());
    let app = App::new(
        fixture
            .setup(Setup {
                auth_requests: Some(Arc::new(Arc::clone(&storage))),
                ..Setup::default()
            })
            .scope("openid profile")
            .forwarded_param("scope")
            .build()
            .unwrap(),
    );
    let url = authorize_url(&app, login);
    let state = all(&url, "state").remove(0);
    run(storage.get(&state)).unwrap().unwrap().scope
}

#[test]
fn records_the_configured_scope_when_a_forwarding_request_sends_an_empty_scope() {
    assert_eq!(
        recorded_scope("/auth/login?scope=").as_deref(),
        Some("openid profile")
    );
}

#[test]
fn records_a_forwarded_scope_as_the_scope_the_authorization_requested() {
    assert_eq!(
        recorded_scope("/auth/login?scope=openid+email").as_deref(),
        Some("openid email")
    );
}

#[test]
fn sends_one_scope_when_a_forwarded_name_differs_from_it_only_in_case() {
    let url = authorize_url(
        &app(|bff| bff.scope("openid profile").forwarded_param("Scope")),
        "/auth/login?Scope=openid+email",
    );
    assert_eq!(all(&url, "scope"), ["openid email"]);
    assert!(all(&url, "Scope").is_empty());
}

#[test]
fn forwards_a_prompt_when_forwarded_params_names_it() {
    let url = authorize_url(
        &app(|bff| bff.forwarded_param("prompt")),
        "/auth/login?prompt=login",
    );
    assert_eq!(all(&url, "prompt"), ["login"]);
}

#[test]
fn keeps_a_pinned_prompt_out_of_the_browsers_reach() {
    let url = authorize_url(
        &app(|bff| bff.extra_param("prompt", "consent")),
        "/auth/login?prompt=none",
    );
    assert_eq!(all(&url, "prompt"), ["consent"]);
}

#[test]
fn sends_one_prompt_when_a_pinned_name_differs_from_it_only_in_case() {
    let url = authorize_url(
        &app(|bff| bff.extra_param("Prompt", "consent")),
        "/auth/login?prompt=none",
    );
    assert_eq!(all(&url, "prompt"), ["consent"]);
    assert!(all(&url, "Prompt").is_empty());
}

#[test]
fn refuses_a_pinned_scope_beside_the_scope_option() {
    let message = refused(|bff| bff.scope("openid").extra_param("scope", "openid email"));
    assert!(
        message.contains("extra_params may not set \"scope\" while the BFF's scope is set"),
        "{message}"
    );
}

#[test]
fn refuses_a_pinned_scope_that_differs_from_the_option_only_in_case() {
    let message = refused(|bff| bff.scope("openid").extra_param("Scope", "openid email"));
    assert!(
        message.contains("extra_params may not set \"Scope\" while the BFF's scope is set"),
        "{message}"
    );
}

#[test]
fn keeps_the_redirect_uri_the_client_owns() {
    let url = authorize_url(
        &app(|bff| bff),
        "/auth/login?redirect_uri=https://evil.example",
    );
    assert_eq!(all(&url, "redirect_uri"), [REDIRECT_URI]);
}
