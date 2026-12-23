//! `describe("RP-Initiated Logout")`.

use std::sync::Arc;
use std::time::SystemTime;

use http::StatusCode;
use http::header::LOCATION;
use udibo_oauth2::bff::{Bff, BffBuilder, SessionData};
use udibo_oauth2::client::{
    AuthorizationServerEndpoints, DirectClient, DirectClientOptions, TokenBundle,
};

use crate::{
    AUTHORIZE_URL, App, CLIENT_ID, CLIENT_SECRET, Fixture, ISSUER, REDIRECT_URI, REVOKE_URL, Req,
    SESSION, Setup, TOKEN_URL, fixture, header, query_param, run, set_cookies, warnings_during,
};

fn rp_bff(fixture: &Fixture, client: Option<Arc<DirectClient>>) -> BffBuilder {
    let client = client.unwrap_or_else(|| {
        Arc::new(
            DirectClient::new(
                DirectClientOptions::new(CLIENT_ID, fixture.http.clone())
                    .with_client_secret(CLIENT_SECRET)
                    .with_redirect_uri(REDIRECT_URI)
                    .with_allow_insecure_endpoints(true)
                    .with_expected_issuer(crate::ISSUER)
                    .with_endpoints(
                        AuthorizationServerEndpoints::new()
                            .with_jwks(crate::JWKS_URL)
                            .with_authorization(AUTHORIZE_URL)
                            .with_token(TOKEN_URL)
                            .with_revocation(REVOKE_URL)
                            .with_end_session(format!("{ISSUER}/end_session")),
                    ),
            )
            .unwrap(),
        )
    });
    fixture
        .setup(Setup {
            client: Some(client),
            ..Setup::default()
        })
        .default_return_to("/")
        .rp_initiated_logout(true)
}

fn seed(bff: &Bff, id_token: Option<&str>) -> String {
    let mut tokens = TokenBundle::new("at");
    tokens.id_token = id_token.map(Into::into);
    let mut data = SessionData::new(tokens, SystemTime::now());
    data.refresh_token = Some("rt".into());
    run(bff.session_store().create(data)).unwrap()
}

fn logout(app: &App, target: &str, value: &str) -> udibo_oauth2::Response {
    app.send(Req::post(target).cookie(&format!("{SESSION}={value}")))
}

fn end_session_of(location: &str) -> String {
    let url = url::Url::parse(location).unwrap();
    format!("{}{}", url.origin().ascii_serialization(), url.path())
}

#[test]
fn redirects_to_the_end_session_endpoint_with_id_token_hint_and_post_logout_redirect_uri() {
    let fixture = fixture();
    let app = App::new(rp_bff(&fixture, None).build().unwrap());
    let value = seed(&app.bff, Some("the-id-token"));
    let response = logout(&app, "http://localhost/auth/logout?return_to=/done", &value);

    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let location = header(&response, LOCATION).unwrap();
    assert_eq!(end_session_of(&location), format!("{ISSUER}/end_session"));
    assert_eq!(
        query_param(&location, "id_token_hint").as_deref(),
        Some("the-id-token")
    );
    assert_eq!(
        query_param(&location, "post_logout_redirect_uri"),
        Some(format!("{ISSUER}/done"))
    );
    assert!(
        set_cookies(&response)
            .join(", ")
            .contains("oauth2_session=")
    );
}

#[test]
fn omits_id_token_hint_when_the_session_has_no_id_token() {
    let fixture = fixture();
    let app = App::new(rp_bff(&fixture, None).build().unwrap());
    let value = seed(&app.bff, None);
    let response = logout(&app, "http://localhost/auth/logout", &value);
    let location = header(&response, LOCATION).unwrap();
    assert_eq!(end_session_of(&location), format!("{ISSUER}/end_session"));
    assert_eq!(query_param(&location, "id_token_hint"), None);
    assert_eq!(
        query_param(&location, "post_logout_redirect_uri"),
        Some(format!("{ISSUER}/"))
    );
}

fn post_logout_redirect_uri(bff: Bff, target: &str) -> Option<String> {
    let app = App::new(bff);
    let value = seed(&app.bff, Some("x"));
    let response = logout(&app, target, &value);
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    query_param(
        &header(&response, LOCATION).unwrap(),
        "post_logout_redirect_uri",
    )
}

#[test]
fn builds_post_logout_redirect_uri_on_the_redirect_uris_origin_behind_a_tls_proxy() {
    let fixture = fixture();
    let client = fixture.proxied_client(Some("https://app.example/auth/callback"));
    let bff = rp_bff(&fixture, Some(client)).build().unwrap();
    assert_eq!(
        post_logout_redirect_uri(bff, "http://app.example/auth/logout?return_to=/done").as_deref(),
        Some("https://app.example/done")
    );
}

#[test]
fn prefers_resolve_origin_over_the_redirect_uris_origin() {
    let fixture = fixture();
    let client = fixture.proxied_client(Some("https://app.example/auth/callback"));
    let bff = rp_bff(&fixture, Some(client))
        .resolve_origin(Arc::new(|_| Some("https://tenant.example".to_owned())))
        .build()
        .unwrap();
    assert_eq!(
        post_logout_redirect_uri(bff, "http://app.example/auth/logout?return_to=/done").as_deref(),
        Some("https://tenant.example/done")
    );
}

#[test]
fn uses_the_requests_origin_when_no_redirect_uri_is_configured() {
    let fixture = fixture();
    let client = fixture.proxied_client(None);
    let bff = rp_bff(&fixture, Some(client)).build().unwrap();
    assert_eq!(
        post_logout_redirect_uri(bff, "http://app.example/auth/logout?return_to=/done").as_deref(),
        Some("http://app.example/done")
    );
}

#[test]
fn uses_the_requests_origin_under_derive_redirect_uri_as_sign_in_does() {
    let fixture = fixture();
    let client = fixture.proxied_client(Some("https://app.example/auth/callback"));
    let bff = rp_bff(&fixture, Some(client))
        .derive_redirect_uri(true)
        .build()
        .unwrap();
    assert_eq!(
        post_logout_redirect_uri(bff, "http://preview.example/auth/logout?return_to=/done")
            .as_deref(),
        Some("http://preview.example/done")
    );
}

#[test]
fn guards_post_logout_redirect_uri_against_open_redirects() {
    let fixture = fixture();
    let bff = rp_bff(&fixture, None).build().unwrap();
    assert_eq!(
        post_logout_redirect_uri(
            bff,
            "http://localhost/auth/logout?return_to=https://evil.example/x"
        ),
        Some(format!("{ISSUER}/"))
    );
}

#[test]
fn falls_back_to_a_local_redirect_when_no_end_session_endpoint_is_known_and_says_so_once() {
    let fixture = fixture();
    let app = App::new(fixture.bff().rp_initiated_logout(true).build().unwrap());
    let ((), warnings) = warnings_during(|| {
        for _ in 0..2 {
            let value = run(app
                .bff
                .session_store()
                .create(SessionData::new(TokenBundle::new("at"), SystemTime::now())))
            .unwrap();
            let response = logout(&app, "/auth/logout?return_to=/done", &value);
            assert_eq!(response.status(), StatusCode::SEE_OTHER);
            assert_eq!(header(&response, LOCATION).as_deref(), Some("/done"));
        }
    });
    assert_eq!(
        warnings.len(),
        1,
        "the operator is told the logout is local-only once: {warnings:?}"
    );
    assert!(
        warnings[0].contains("rp_initiated_logout is on"),
        "{warnings:?}"
    );
    assert!(warnings[0].contains("end_session"), "{warnings:?}");
}

#[test]
fn off_by_default_does_a_plain_local_redirect_even_with_an_end_session_endpoint() {
    let fixture = fixture();
    let app = App::new(
        rp_bff(&fixture, None)
            .rp_initiated_logout(false)
            .build()
            .unwrap(),
    );
    let value = seed(&app.bff, Some("x"));
    let response = logout(&app, "/auth/logout?return_to=/done", &value);
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(header(&response, LOCATION).as_deref(), Some("/done"));
}
