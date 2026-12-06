//! The memory authorization server: one call builds a real server over the
//! in-memory stores that a client under test reaches in-process.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests fail by panicking"
)]

use std::borrow::Cow;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use futures_executor::block_on;
use http::header::{AUTHORIZATION, CONTENT_TYPE, LOCATION, WWW_AUTHENTICATE};
use http::{Method, StatusCode};
use serde_json::Value;
use udibo_oauth2::authorization::Endpoints;
use udibo_oauth2::basic_auth::encode_basic_auth;
use udibo_oauth2::error::ErrorCode;
use udibo_oauth2::models::{Client, GrantType, User};
use udibo_oauth2::pkce::{generate_code_challenge, generate_code_verifier};
use udibo_oauth2::transport::{HttpClient, HttpLimits};
use udibo_oauth2::{OAuth2Types, Response};
use udibo_oauth2_testing::clock::ManualClock;
use udibo_oauth2_testing::server::{DEFAULT_ISSUER, MemoryAuthorizationServer};

const REDIRECT_URI: &str = "http://localhost/callback";

#[derive(Clone, Debug)]
struct TestClient {
    id: &'static str,
    grants: Vec<GrantType>,
    redirect_uris: Vec<String>,
}

impl Client for TestClient {
    fn id(&self) -> &str {
        self.id
    }

    fn grants(&self) -> &[GrantType] {
        &self.grants
    }

    fn redirect_uris(&self) -> &[String] {
        &self.redirect_uris
    }
}

#[derive(Clone, Debug)]
struct TestUser(&'static str);

impl User for TestUser {
    fn id(&self) -> Cow<'_, str> {
        Cow::Borrowed(self.0)
    }

    fn username(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed(self.0))
    }
}

#[derive(Clone, Debug)]
struct App;

impl OAuth2Types for App {
    type Client = TestClient;
    type User = TestUser;
}

fn machine() -> TestClient {
    TestClient {
        id: "m2m",
        grants: vec![GrantType::ClientCredentials],
        redirect_uris: Vec::new(),
    }
}

fn web() -> TestClient {
    TestClient {
        id: "web",
        grants: vec![GrantType::AuthorizationCode, GrantType::RefreshToken],
        redirect_uris: vec![REDIRECT_URI.to_owned()],
    }
}

fn send(oauth: &MemoryAuthorizationServer<App>, request: http::Request<Bytes>) -> Response {
    block_on(oauth.send(request, HttpLimits::new(Duration::from_secs(5), 1 << 20))).unwrap()
}

fn post(path: &str, client: (&str, &str), body: &str) -> http::Request<Bytes> {
    post_to(&format!("{DEFAULT_ISSUER}{path}"), client, body)
}

fn post_to(url: &str, client: (&str, &str), body: &str) -> http::Request<Bytes> {
    http::Request::post(url)
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(AUTHORIZATION, encode_basic_auth(client.0, client.1))
        .body(Bytes::from(body.to_owned()))
        .unwrap()
}

fn get(path: &str) -> http::Request<Bytes> {
    http::Request::get(format!("{DEFAULT_ISSUER}{path}"))
        .body(Bytes::new())
        .unwrap()
}

fn json(response: &Response) -> Value {
    serde_json::from_slice(response.body()).unwrap()
}

fn location_param(response: &Response, name: &str) -> Option<String> {
    let location = response.headers().get(LOCATION)?.to_str().unwrap();
    let url = url::Url::parse(location).unwrap();
    url.query_pairs()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

struct Pkce {
    verifier: String,
    challenge: String,
}

fn pkce() -> Pkce {
    let verifier = generate_code_verifier();
    let challenge = generate_code_challenge(&verifier);
    Pkce {
        verifier,
        challenge,
    }
}

fn authorize_url(pkce: &Pkce) -> String {
    format!(
        "{DEFAULT_ISSUER}/authorize?response_type=code&client_id=web&redirect_uri={}&state=s1&code_challenge={}&code_challenge_method=S256",
        url::form_urlencoded::byte_serialize(REDIRECT_URI.as_bytes()).collect::<String>(),
        pkce.challenge,
    )
}

fn exchange(oauth: &MemoryAuthorizationServer<App>, code: &str, pkce: &Pkce) -> Response {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", code)
        .append_pair("redirect_uri", REDIRECT_URI)
        .append_pair("code_verifier", &pkce.verifier)
        .finish();
    send(oauth, post("/token", ("web", "web-secret"), &body))
}

#[test]
fn issues_client_credentials_tokens_through_the_token_endpoint() {
    let oauth = MemoryAuthorizationServer::<App>::builder()
        .client(machine(), Some("s"), None)
        .build()
        .unwrap();
    let response = send(
        &oauth,
        post("/token", ("m2m", "s"), "grant_type=client_credentials"),
    );
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json(&response)["token_type"], "Bearer");
}

#[test]
fn serves_metadata_naming_the_endpoints_it_dispatches() {
    let oauth = MemoryAuthorizationServer::<App>::builder().build().unwrap();
    let metadata = json(&send(
        &oauth,
        get("/.well-known/oauth-authorization-server"),
    ));
    assert_eq!(metadata["issuer"], DEFAULT_ISSUER);
    assert_eq!(metadata["token_endpoint"], "http://localhost/token");
    assert_eq!(
        metadata["device_authorization_endpoint"],
        "http://localhost/device_authorization"
    );
    let grants: Vec<&str> = metadata["grant_types_supported"]
        .as_array()
        .unwrap()
        .iter()
        .map(|grant| grant.as_str().unwrap())
        .collect();
    assert!(grants.contains(&"authorization_code"));
    assert!(grants.contains(&"client_credentials"));
    assert!(grants.contains(&"refresh_token"));
    assert!(grants.contains(&"urn:ietf:params:oauth:grant-type:device_code"));
    assert!(!grants.contains(&"password"));
}

#[test]
fn answers_not_found_for_a_path_or_method_no_endpoint_serves() {
    let oauth = MemoryAuthorizationServer::<App>::builder().build().unwrap();
    assert_eq!(
        send(&oauth, get("/elsewhere")).status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(send(&oauth, get("/token")).status(), StatusCode::NOT_FOUND);
    assert_eq!(
        send(&oauth, get("/authorize")).status(),
        StatusCode::NOT_FOUND
    );
}

#[test]
fn authorize_signs_in_as_the_first_user_and_the_code_exchanges_for_tokens() {
    let oauth = MemoryAuthorizationServer::<App>::builder()
        .user(TestUser("alice"), "pw")
        .user(TestUser("bob"), "pw")
        .client(web(), Some("web-secret"), None)
        .build()
        .unwrap();
    let pkce = pkce();
    let redirect = block_on(oauth.authorize(&authorize_url(&pkce))).unwrap();
    assert_eq!(redirect.status(), StatusCode::FOUND);
    assert_eq!(location_param(&redirect, "state").as_deref(), Some("s1"));
    let code = location_param(&redirect, "code").unwrap();

    let tokens = exchange(&oauth, &code, &pkce);
    assert_eq!(tokens.status(), StatusCode::OK);
    let tokens = json(&tokens);
    assert!(tokens["refresh_token"].is_string());

    let introspection = send(
        &oauth,
        post(
            "/introspect",
            ("web", "web-secret"),
            &format!("token={}", tokens["access_token"].as_str().unwrap()),
        ),
    );
    let introspection = json(&introspection);
    assert_eq!(introspection["active"], true);
    assert_eq!(introspection["sub"], "alice");
}

#[test]
fn authorize_as_signs_in_as_the_given_user() {
    let oauth = MemoryAuthorizationServer::<App>::builder()
        .user(TestUser("alice"), "pw")
        .client(web(), Some("web-secret"), None)
        .build()
        .unwrap();
    oauth.add_user(TestUser("bob"), "pw").unwrap();
    let pkce = pkce();
    let redirect = block_on(oauth.authorize_as(&authorize_url(&pkce), TestUser("bob"))).unwrap();
    let code = location_param(&redirect, "code").unwrap();
    let tokens = json(&exchange(&oauth, &code, &pkce));
    let introspection = json(&send(
        &oauth,
        post(
            "/introspect",
            ("web", "web-secret"),
            &format!("token={}", tokens["access_token"].as_str().unwrap()),
        ),
    ));
    assert_eq!(introspection["sub"], "bob");
}

#[test]
fn authorize_without_a_user_is_an_error_until_one_is_added() {
    let oauth = MemoryAuthorizationServer::<App>::builder()
        .client(web(), Some("web-secret"), None)
        .build()
        .unwrap();
    let pkce = pkce();
    let error = block_on(oauth.authorize(&authorize_url(&pkce))).unwrap_err();
    assert_eq!(error.code(), ErrorCode::Server);

    oauth.add_user(TestUser("carol"), "pw").unwrap();
    let redirect = block_on(oauth.authorize(&authorize_url(&pkce))).unwrap();
    assert!(location_param(&redirect, "code").is_some());
}

#[test]
fn authorize_refuses_a_value_that_is_not_a_url() {
    let oauth = MemoryAuthorizationServer::<App>::builder()
        .user(TestUser("alice"), "pw")
        .build()
        .unwrap();
    let error = block_on(oauth.authorize("not a url")).unwrap_err();
    assert_eq!(error.code(), ErrorCode::InvalidRequest);
}

#[test]
fn issues_no_refresh_token_while_the_refresh_token_grant_is_off() {
    let oauth = MemoryAuthorizationServer::<App>::builder()
        .grants([GrantType::AuthorizationCode])
        .user(TestUser("alice"), "pw")
        .client(web(), Some("web-secret"), None)
        .build()
        .unwrap();
    let pkce = pkce();
    let redirect = block_on(oauth.authorize(&authorize_url(&pkce))).unwrap();
    let code = location_param(&redirect, "code").unwrap();
    let tokens = json(&exchange(&oauth, &code, &pkce));
    assert!(tokens["access_token"].is_string());
    assert!(tokens.get("refresh_token").is_none());
}

#[test]
fn answers_not_found_for_another_host_or_scheme() {
    let oauth = MemoryAuthorizationServer::<App>::builder()
        .client(machine(), Some("s"), None)
        .build()
        .unwrap();
    for url in [
        "http://elsewhere.example/token",
        "https://localhost/token",
        "http://localhost:8080/token",
        "/token",
    ] {
        let response = send(
            &oauth,
            post_to(url, ("m2m", "s"), "grant_type=client_credentials"),
        );
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{url}");
    }
    let metadata =
        http::Request::get("http://elsewhere.example/.well-known/oauth-authorization-server")
            .body(Bytes::new())
            .unwrap();
    assert_eq!(send(&oauth, metadata).status(), StatusCode::NOT_FOUND);
    let upper = post_to(
        "HTTP://LOCALHOST/token",
        ("m2m", "s"),
        "grant_type=client_credentials",
    );
    assert_eq!(send(&oauth, upper).status(), StatusCode::OK);
}

fn password_tokens(grants: &[GrantType]) -> Value {
    let oauth = MemoryAuthorizationServer::<App>::builder()
        .grants(grants.iter().cloned())
        .user(TestUser("alice"), "pw")
        .client(
            TestClient {
                id: "legacy",
                grants: vec![GrantType::Password, GrantType::RefreshToken],
                redirect_uris: Vec::new(),
            },
            Some("s"),
            None,
        )
        .build()
        .unwrap();
    let response = send(
        &oauth,
        post(
            "/token",
            ("legacy", "s"),
            "grant_type=password&username=alice&password=pw",
        ),
    );
    assert_eq!(response.status(), StatusCode::OK);
    json(&response)
}

#[test]
fn the_password_grant_issues_a_refresh_token_only_with_the_refresh_token_grant() {
    let with = password_tokens(&[GrantType::Password, GrantType::RefreshToken]);
    assert!(with["refresh_token"].is_string());
    let without = password_tokens(&[GrantType::Password]);
    assert!(without["access_token"].is_string());
    assert!(without.get("refresh_token").is_none());
}

#[test]
fn a_repeated_grant_counts_once() {
    let oauth = MemoryAuthorizationServer::<App>::builder()
        .grants([GrantType::ClientCredentials, GrantType::ClientCredentials])
        .client(machine(), Some("s"), None)
        .build()
        .unwrap();
    assert_eq!(oauth.server().grant_types().count(), 1);
    let response = send(
        &oauth,
        post("/token", ("m2m", "s"), "grant_type=client_credentials"),
    );
    assert_eq!(response.status(), StatusCode::OK);
}

#[test]
fn enables_the_password_grant_when_asked() {
    let oauth = MemoryAuthorizationServer::<App>::builder()
        .grants([GrantType::Password])
        .user(TestUser("alice"), "pw")
        .client(
            TestClient {
                id: "legacy",
                grants: vec![GrantType::Password],
                redirect_uris: Vec::new(),
            },
            Some("s"),
            None,
        )
        .build()
        .unwrap();
    let response = send(
        &oauth,
        post(
            "/token",
            ("legacy", "s"),
            "grant_type=password&username=alice&password=pw",
        ),
    );
    assert_eq!(response.status(), StatusCode::OK);
}

#[test]
fn refuses_a_grant_it_cannot_enable() {
    let error = MemoryAuthorizationServer::<App>::builder()
        .grants([GrantType::TokenExchange])
        .build()
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::Server);
}

#[test]
fn refuses_a_duplicate_seed() {
    let error = MemoryAuthorizationServer::<App>::builder()
        .client(machine(), Some("s"), None)
        .client(machine(), Some("s"), None)
        .build()
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::Server);
}

#[test]
fn a_manual_clock_crosses_the_code_expiry() {
    let start = SystemTime::UNIX_EPOCH + Duration::from_secs(1_900_000_000);
    let clock = Arc::new(ManualClock::new(start));
    let oauth = MemoryAuthorizationServer::<App>::builder()
        .clock(clock.clone())
        .user(TestUser("alice"), "pw")
        .client(web(), Some("web-secret"), None)
        .build()
        .unwrap();
    let pkce = pkce();
    let redirect = block_on(oauth.authorize(&authorize_url(&pkce))).unwrap();
    let code = location_param(&redirect, "code").unwrap();

    clock.advance(Duration::from_secs(3_600));
    let response = exchange(&oauth, &code, &pkce);
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json(&response)["error"], "invalid_grant");
}

#[test]
fn dispatches_to_endpoint_urls_the_builder_sets_and_drops_empty_ones() {
    let mut endpoints = Endpoints::default();
    endpoints.token = Some("https://tokens.example/oauth2/token".to_owned());
    endpoints.revocation = Some(String::new());
    let oauth = MemoryAuthorizationServer::<App>::builder()
        .endpoints(endpoints)
        .client(machine(), Some("s"), None)
        .build()
        .unwrap();
    let response = send(
        &oauth,
        post_to(
            "https://tokens.example/oauth2/token",
            ("m2m", "s"),
            "grant_type=client_credentials",
        ),
    );
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        send(
            &oauth,
            post(
                "/oauth2/token",
                ("m2m", "s"),
                "grant_type=client_credentials"
            )
        )
        .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        send(
            &oauth,
            post("/token", ("m2m", "s"), "grant_type=client_credentials")
        )
        .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        send(&oauth, post("/revoke", ("m2m", "s"), "token=x")).status(),
        StatusCode::NOT_FOUND
    );
    let metadata = json(&send(
        &oauth,
        get("/.well-known/oauth-authorization-server"),
    ));
    assert!(metadata.get("revocation_endpoint").is_none());
}

#[test]
fn starts_device_authorization_with_the_default_verification_uri() {
    let oauth = MemoryAuthorizationServer::<App>::builder()
        .client(
            TestClient {
                id: "tv",
                grants: vec![GrantType::DeviceCode],
                redirect_uris: Vec::new(),
            },
            Some("s"),
            None,
        )
        .build()
        .unwrap();
    let response = send(&oauth, post("/device_authorization", ("tv", "s"), ""));
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        json(&response)["verification_uri"],
        "http://localhost/device"
    );
}

#[test]
fn configure_reaches_options_the_builder_does_not_cover() {
    let oauth = MemoryAuthorizationServer::<App>::builder()
        .configure(|builder| builder.realm("configured"))
        .build()
        .unwrap();
    let response = send(
        &oauth,
        http::Request::builder()
            .method(Method::GET)
            .uri("http://localhost/userinfo")
            .body(Bytes::new())
            .unwrap(),
    );
    let challenge = response.headers().get(WWW_AUTHENTICATE);
    assert!(
        challenge.is_none_or(|value| value.to_str().unwrap().contains("configured")),
        "{response:?}"
    );
    assert_eq!(oauth.server().realm(), "configured");
}

#[test]
fn context_exposes_the_stores_to_seed_mid_test() {
    let oauth = MemoryAuthorizationServer::<App>::builder().build().unwrap();
    oauth
        .context()
        .clients
        .add(machine(), Some("s"), None)
        .unwrap();
    let response = send(
        &oauth,
        post("/token", ("m2m", "s"), "grant_type=client_credentials"),
    );
    assert_eq!(response.status(), StatusCode::OK);
}

#[cfg(feature = "client")]
mod direct_client {
    use udibo_oauth2::client::{
        DirectClient, DirectClientOptions, LoginOptions, MemoryAuthRequestStorage,
        MemoryRefreshTokenStorage, VerifyIssuerOptions,
    };

    use super::*;

    #[test]
    fn a_direct_client_signs_in_and_refreshes_against_it() {
        let oauth = Arc::new(
            MemoryAuthorizationServer::<App>::builder()
                .user(TestUser("alice"), "pw")
                .client(web(), Some("web-secret"), None)
                .build()
                .unwrap(),
        );
        let client = DirectClient::new(
            DirectClientOptions::new("web", oauth.clone())
                .with_client_secret("web-secret")
                .with_issuer(DEFAULT_ISSUER)
                .with_allow_insecure_endpoints(true)
                .with_redirect_uri(REDIRECT_URI)
                .with_auth_request_storage(Arc::new(MemoryAuthRequestStorage::new()))
                .with_refresh_token_storage(Arc::new(MemoryRefreshTokenStorage::new())),
        )
        .unwrap();

        let login = block_on(client.login(LoginOptions::new())).unwrap();
        let redirect = block_on(oauth.authorize(&login.url)).unwrap();
        let location = redirect.headers().get(LOCATION).unwrap().to_str().unwrap();
        let query = url::Url::parse(location)
            .unwrap()
            .query()
            .unwrap()
            .to_owned();
        let signed_in =
            block_on(client.handle_authorization_callback(&query, &VerifyIssuerOptions::new()))
                .unwrap();

        let refreshed = block_on(client.refresh()).unwrap();
        assert_ne!(
            refreshed.expose_secret(),
            signed_in.tokens.access_token.expose_secret()
        );
    }
}
