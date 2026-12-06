//! An actor the sign-in hook reports rides from the code to the access
//! token, and no refresh token is issued for it.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests fail by panicking"
)]

use std::borrow::Cow;
use std::time::Duration;

use bytes::Bytes;
use futures_executor::block_on;
use http::StatusCode;
use http::header::{AUTHORIZATION, CONTENT_TYPE, LOCATION};
use serde_json::Value;
use udibo_oauth2::authorization::{
    AuthenticateUser, Authenticated, Authentication, AuthorizeAuthentication,
};
use udibo_oauth2::basic_auth::encode_basic_auth;
use udibo_oauth2::error::ServiceError;
use udibo_oauth2::models::{ActorClaim, Client, GrantType, User};
use udibo_oauth2::pkce::{generate_code_challenge, generate_code_verifier};
use udibo_oauth2::services::async_trait;
use udibo_oauth2::transport::{HttpClient, HttpLimits};
use udibo_oauth2::{OAuth2Types, Request, Response};
use udibo_oauth2_testing::server::{
    DEFAULT_ISSUER, MemoryAuthorizationServer, MemoryServerContext,
};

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

struct ActingAs(ActorClaim);

#[async_trait]
impl AuthenticateUser<App, MemoryServerContext<App>> for ActingAs {
    async fn authenticate(
        &self,
        _request: &Request,
        _context: &MemoryServerContext<App>,
        _authentication: &AuthorizeAuthentication<'_, App>,
    ) -> Result<Authentication<App>, ServiceError> {
        let mut authenticated = Authenticated::new(TestUser("alice"));
        authenticated.actor = Some(self.0.clone());
        Ok(Authentication::Authenticated(authenticated))
    }
}

fn actor(sub: &str, client_id: &str, act: Option<ActorClaim>) -> ActorClaim {
    ActorClaim {
        sub: sub.to_owned(),
        client_id: client_id.to_owned(),
        act: act.map(Box::new),
    }
}

fn server() -> MemoryAuthorizationServer<App> {
    MemoryAuthorizationServer::<App>::builder()
        .user(TestUser("alice"), "pw")
        .client(web(), Some("web-secret"), None)
        .build()
        .unwrap()
}

#[test]
fn names_the_actor_in_the_access_token_and_issues_no_refresh_token() {
    let oauth = server();
    let support = actor(
        "support-7",
        "support-console",
        Some(actor("agent", "agent-app", None)),
    );
    let pkce = pkce();
    let redirect =
        block_on(oauth.authorize_with(&authorize_url(&pkce), &ActingAs(support.clone()), None))
            .unwrap();
    let code = location_param(&redirect, "code").expect("a code");
    let tokens = exchange(&oauth, &code, &pkce);
    assert_eq!(tokens.status(), StatusCode::OK);
    let tokens = json(&tokens);
    assert!(tokens.get("refresh_token").is_none(), "{tokens}");
    let introspection = json(&send(
        &oauth,
        post(
            "/introspect",
            ("web", "web-secret"),
            &format!("token={}", tokens["access_token"].as_str().unwrap()),
        ),
    ));
    assert_eq!(introspection["active"], true);
    assert_eq!(introspection["sub"], "alice");
    assert_eq!(
        introspection["act"],
        serde_json::to_value(&support).unwrap()
    );
}

#[test]
fn refuses_a_malformed_actor_before_issuing_a_code() {
    let oauth = server();
    let deep = (0..8).fold(actor("a", "c", None), |inner, _| {
        actor("a", "c", Some(inner))
    });
    for malformed in [
        actor("", "support-console", None),
        actor("support-7", "", None),
        actor("support-7", "support-console", Some(actor("x", "", None))),
        deep,
    ] {
        let pkce = pkce();
        let redirect =
            block_on(oauth.authorize_with(&authorize_url(&pkce), &ActingAs(malformed), None))
                .unwrap();
        assert_eq!(redirect.status(), StatusCode::FOUND);
        assert_eq!(
            location_param(&redirect, "error").as_deref(),
            Some("server_error")
        );
        assert_eq!(location_param(&redirect, "code"), None);
    }
}
