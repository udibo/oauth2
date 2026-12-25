use std::borrow::Cow;
use std::time::Duration;

use bytes::Bytes;
use futures_executor::block_on;
use http::header::{AUTHORIZATION, CONTENT_TYPE, LOCATION};
use serde_json::Value;
use udibo_oauth2::basic_auth::encode_basic_auth;
use udibo_oauth2::models::{Client, GrantType, User};
use udibo_oauth2::pkce::{generate_code_challenge, generate_code_verifier};
use udibo_oauth2::transport::{HttpClient, HttpLimits};
use udibo_oauth2::{OAuth2Types, Response};
use udibo_oauth2_testing::server::{DEFAULT_ISSUER, MemoryAuthorizationServer};

pub(crate) const REDIRECT_URI: &str = "http://localhost/callback";

#[derive(Clone, Debug)]
pub(crate) struct TestClient {
    pub(crate) id: &'static str,
    pub(crate) grants: Vec<GrantType>,
    pub(crate) redirect_uris: Vec<String>,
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
pub(crate) struct TestUser(pub(crate) &'static str);

impl User for TestUser {
    fn id(&self) -> Cow<'_, str> {
        Cow::Borrowed(self.0)
    }

    fn username(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed(self.0))
    }
}

#[derive(Clone, Debug)]
pub(crate) struct App;

impl OAuth2Types for App {
    type Client = TestClient;
    type User = TestUser;
}

pub(crate) fn web() -> TestClient {
    TestClient {
        id: "web",
        grants: vec![GrantType::AuthorizationCode, GrantType::RefreshToken],
        redirect_uris: vec![REDIRECT_URI.to_owned()],
    }
}

pub(crate) fn send(
    oauth: &MemoryAuthorizationServer<App>,
    request: http::Request<Bytes>,
) -> Response {
    block_on(oauth.send(request, HttpLimits::new(Duration::from_secs(5), 1 << 20))).unwrap()
}

pub(crate) fn post(path: &str, client: (&str, &str), body: &str) -> http::Request<Bytes> {
    post_to(&format!("{DEFAULT_ISSUER}{path}"), client, body)
}

pub(crate) fn post_to(url: &str, client: (&str, &str), body: &str) -> http::Request<Bytes> {
    http::Request::post(url)
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(AUTHORIZATION, encode_basic_auth(client.0, client.1))
        .body(Bytes::from(body.to_owned()))
        .unwrap()
}

pub(crate) fn json(response: &Response) -> Value {
    serde_json::from_slice(response.body()).unwrap()
}

pub(crate) fn location_param(response: &Response, name: &str) -> Option<String> {
    let location = response.headers().get(LOCATION)?.to_str().unwrap();
    let url = url::Url::parse(location).unwrap();
    url.query_pairs()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

pub(crate) struct Pkce {
    pub(crate) verifier: String,
    pub(crate) challenge: String,
}

pub(crate) fn pkce() -> Pkce {
    let verifier = generate_code_verifier();
    let challenge = generate_code_challenge(&verifier);
    Pkce {
        verifier,
        challenge,
    }
}

pub(crate) fn authorize_url(pkce: &Pkce) -> String {
    format!(
        "{DEFAULT_ISSUER}/authorize?response_type=code&client_id=web&redirect_uri={}&state=s1&code_challenge={}&code_challenge_method=S256",
        url::form_urlencoded::byte_serialize(REDIRECT_URI.as_bytes()).collect::<String>(),
        pkce.challenge,
    )
}

pub(crate) fn exchange(
    oauth: &MemoryAuthorizationServer<App>,
    code: &str,
    pkce: &Pkce,
) -> Response {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", code)
        .append_pair("redirect_uri", REDIRECT_URI)
        .append_pair("code_verifier", &pkce.verifier)
        .finish();
    send(oauth, post("/token", ("web", "web-secret"), &body))
}
