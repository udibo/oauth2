//! The authorization endpoint: `AuthorizationServer::handle_authorize_request`
//! over the in-memory context, with scripted sign-in and consent hooks.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests fail by panicking"
)]

use std::borrow::Cow;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use futures_executor::block_on;
use http::header::{CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, LOCATION};
use http::{Method, StatusCode};
use serde_json::Value;
use udibo_oauth2::authorization::grants::AuthorizationCodeGrant;
use udibo_oauth2::authorization::{
    AuthenticateUser, Authenticated, Authentication, AuthorizationServer, AuthorizeAuthentication,
    Consent, HandleConsent,
};
use udibo_oauth2::clock::Clock;
use udibo_oauth2::error::{ErrorCode, OAuth2Error, ServiceError};
use udibo_oauth2::models::GrantType;
use udibo_oauth2::models::{AuthenticationContext, Client, User};
use udibo_oauth2::pkce::generate_code_challenge;
use udibo_oauth2::scope::BasicScope;
use udibo_oauth2::services::{
    AuthorizationCodeService, ResourcePolicy, ResourcePolicyContext, StaticResolver, async_trait,
};
use udibo_oauth2::{OAuth2Types, Request, Response};
use udibo_oauth2_testing::MemoryContext;
use url::Url;

const ISSUER: &str = "https://auth.example.com";
const START: u64 = 1_700_000_000;
const REDIRECT: &str = "https://app.example.com/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const RESOURCE: &str = "https://api.example.com/";

#[derive(Clone, Debug)]
struct TestClient {
    id: String,
    grants: Vec<GrantType>,
    redirect_uris: Vec<String>,
}

impl TestClient {
    fn new(id: &str, redirect_uris: &[&str]) -> Self {
        Self {
            id: id.to_owned(),
            grants: vec![GrantType::AuthorizationCode],
            redirect_uris: redirect_uris.iter().map(|&uri| uri.to_owned()).collect(),
        }
    }
}

impl Client for TestClient {
    fn id(&self) -> &str {
        &self.id
    }

    fn grants(&self) -> &[GrantType] {
        &self.grants
    }

    fn redirect_uris(&self) -> &[String] {
        &self.redirect_uris
    }
}

#[derive(Clone, Debug)]
struct TestUser(String);

impl User for TestUser {
    fn id(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.0)
    }

    fn username(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed(&self.0))
    }
}

#[derive(Clone, Debug)]
struct App;

impl OAuth2Types for App {
    type Client = TestClient;
    type User = TestUser;
    type Scope = BasicScope;
}

#[derive(Debug)]
struct Now(Mutex<SystemTime>);

impl Clock for Now {
    fn now(&self) -> SystemTime {
        *self.0.lock().unwrap()
    }
}

fn start() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(START)
}

type Context = Arc<MemoryContext<App>>;

/// What the sign-in hook answers.
#[derive(Clone, Debug)]
enum SignIn {
    User {
        authorized_scope: Option<&'static str>,
        auth_time: Option<u64>,
        reauthenticated: bool,
    },
    Page,
    Deny,
    Fail,
    FailWithUri,
    Crash,
    Upstream,
}

impl SignIn {
    fn user() -> Self {
        Self::User {
            authorized_scope: None,
            auth_time: Some(START),
            reauthenticated: false,
        }
    }
}

/// What the sign-in hook saw.
#[derive(Clone, Debug, Default)]
struct Seen {
    method: String,
    uri: String,
    content_type: Option<String>,
    prompt: Vec<String>,
    max_age: Option<u64>,
    acr_values: Vec<String>,
    resource: Option<String>,
    client: String,
    requested_scope: Option<String>,
    redirect_uri: String,
}

struct SignInHook {
    answer: SignIn,
    seen: Mutex<Option<Seen>>,
}

impl SignInHook {
    fn new(answer: SignIn) -> Self {
        Self {
            answer,
            seen: Mutex::new(None),
        }
    }

    fn seen(&self) -> Seen {
        self.seen
            .lock()
            .unwrap()
            .clone()
            .expect("sign-in hook called")
    }
}

#[async_trait]
impl AuthenticateUser<App, Context> for SignInHook {
    async fn authenticate(
        &self,
        request: &Request,
        _context: &Context,
        authentication: &AuthorizeAuthentication<'_, App>,
    ) -> Result<Authentication<App>, ServiceError> {
        *self.seen.lock().unwrap() = Some(Seen {
            method: request.method().to_string(),
            uri: request.uri().to_string(),
            content_type: request
                .headers()
                .get(CONTENT_TYPE)
                .map(|value| value.to_str().unwrap().to_owned()),
            prompt: authentication.prompt.clone(),
            max_age: authentication.max_age,
            acr_values: authentication.acr_values.clone(),
            resource: authentication.resource.clone(),
            client: authentication.client.id.clone(),
            requested_scope: authentication.requested_scope.map(ToString::to_string),
            redirect_uri: authentication.redirect_uri.to_owned(),
        });
        Ok(match &self.answer {
            SignIn::User {
                authorized_scope,
                auth_time,
                reauthenticated,
            } => {
                let mut authenticated = Authenticated::new(TestUser("user-1".to_owned()));
                authenticated.authorized_scope =
                    authorized_scope.map(|scope| scope.parse().unwrap());
                authenticated.authentication_context = Some(AuthenticationContext {
                    auth_time: *auth_time,
                    acr: Some("urn:example:password".to_owned()),
                    amr: Some(vec!["pwd".to_owned()]),
                });
                authenticated.reauthenticated = *reauthenticated;
                Authentication::Authenticated(authenticated)
            }
            SignIn::Page => Authentication::Respond(page("sign in")),
            SignIn::Deny => Authentication::Denied,
            SignIn::FailWithUri => {
                return Err(OAuth2Error::new(ErrorCode::AccessDenied, "account locked")
                    .with_uri("https://docs.example.com/locked")
                    .into());
            }
            SignIn::Crash => {
                return Err(std::io::Error::other(MARKER).into());
            }
            SignIn::Upstream => {
                upstream_introspection().await?;
                unreachable!("the upstream refuses");
            }
            SignIn::Fail => {
                return Err(OAuth2Error::new(
                    ErrorCode::TemporarilyUnavailable,
                    "secret detail of the outage",
                )
                .into());
            }
        })
    }
}

const MARKER: &str = "hook-internal-marker";

struct RefusingUpstream;

#[async_trait]
impl udibo_oauth2::transport::HttpClient for RefusingUpstream {
    async fn send(
        &self,
        _request: http::Request<Bytes>,
        _limits: udibo_oauth2::transport::HttpLimits,
    ) -> Result<http::Response<Bytes>, udibo_oauth2::transport::HttpError> {
        Ok(http::Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .header(CONTENT_TYPE, "application/json")
            .body(Bytes::from(format!(
                r#"{{"error":"access_denied","error_description":"{MARKER}"}}"#
            )))
            .unwrap())
    }
}

/// Calls an upstream that refuses, as a hook that signs users in through
/// another provider would, and returns its error.
async fn upstream_introspection() -> Result<(), OAuth2Error> {
    let mut endpoints = udibo_oauth2::client::AuthorizationServerEndpoints::new();
    endpoints.introspection = Some("https://upstream.example.com/introspect".to_owned());
    let client = udibo_oauth2::client::DirectClient::new(
        udibo_oauth2::client::DirectClientOptions::new("upstream-app", Arc::new(RefusingUpstream))
            .with_client_secret("s")
            .with_endpoints(endpoints),
    )?;
    client.introspect("token", None).await.map(|_| ())
}

/// Asserts a `server_error` redirect that keeps the state and carries no
/// text of the failure.
fn assert_hidden_server_error_redirect(response: &Response) {
    let url = location(response);
    assert_eq!(
        param(&url, "error").as_deref(),
        Some("server_error"),
        "{url}"
    );
    assert_eq!(param(&url, "state").as_deref(), Some("xyz"));
    assert_eq!(param(&url, "code"), None);
    assert!(!url.as_str().contains(MARKER), "{url}");
    assert!(!format!("{:?}", response.headers()).contains(MARKER));
}

/// What the consent hook answers.
#[derive(Clone, Debug)]
enum Answer {
    Approve(Option<&'static str>),
    Deny,
    Page,
    Crash,
}

struct ConsentHook {
    answer: Answer,
    asked: Mutex<Vec<Option<String>>>,
}

impl ConsentHook {
    fn new(answer: Answer) -> Self {
        Self {
            answer,
            asked: Mutex::new(Vec::new()),
        }
    }

    fn asked(&self) -> Vec<Option<String>> {
        self.asked.lock().unwrap().clone()
    }
}

#[async_trait]
impl HandleConsent<App, Context> for ConsentHook {
    async fn consent(
        &self,
        _request: &Request,
        _context: &Context,
        scope: Option<&BasicScope>,
        _user: &TestUser,
        _authentication: &AuthorizeAuthentication<'_, App>,
    ) -> Result<Consent<App>, ServiceError> {
        self.asked
            .lock()
            .unwrap()
            .push(scope.map(ToString::to_string));
        Ok(match self.answer {
            Answer::Approve(scope) => Consent::Approved {
                scope: scope.map(|scope| scope.parse().unwrap()),
            },
            Answer::Deny => Consent::Denied,
            Answer::Page => Consent::Respond(page("consent")),
            Answer::Crash => return Err(std::io::Error::other(MARKER).into()),
        })
    }
}

fn page(text: &str) -> Response {
    let mut response = Response::new(Bytes::from(text.to_owned()));
    response
        .headers_mut()
        .insert(CONTENT_TYPE, "text/html".parse().unwrap());
    response
}

/// Each (resource, scope, grant type) the resource policy was asked about.
type Asked = Arc<Mutex<Vec<(Option<String>, Option<String>, String)>>>;

/// Accepts `RESOURCE`, and no resource at all, and records what it was asked.
#[derive(Default)]
struct Policy(Asked);

#[async_trait]
impl ResourcePolicy<App> for Policy {
    async fn accepted_resource(
        &self,
        _client: &TestClient,
        _user: Option<&TestUser>,
        resource: Option<&str>,
        scope: Option<&BasicScope>,
        context: &ResourcePolicyContext,
    ) -> Result<bool, ServiceError> {
        self.0.lock().unwrap().push((
            resource.map(str::to_owned),
            scope.map(ToString::to_string),
            context.grant_type.to_string(),
        ));
        Ok(resource.is_none_or(|resource| resource == RESOURCE))
    }
}

struct Fixture {
    server: AuthorizationServer<App, StaticResolver<MemoryContext<App>>>,
    context: Context,
}

#[derive(Default)]
struct Options {
    no_grant: bool,
    optional_pkce: bool,
    policy: Option<Asked>,
    no_issuer: bool,
    empty_issuer: bool,
    public_suffix: bool,
    max_body_bytes: Option<usize>,
    prompt_values: Option<Vec<String>>,
}

fn fixture_with(options: Options) -> Fixture {
    let clock = Arc::new(Now(Mutex::new(start())));
    let issuer = if options.empty_issuer {
        Some("")
    } else {
        (!options.no_issuer).then_some(ISSUER)
    };
    let memory = MemoryContext::<App>::with_clock(issuer, clock.clone());
    memory
        .users
        .add(TestUser("user-1".to_owned()), "password")
        .unwrap();
    for client in [
        TestClient::new("app", &[REDIRECT]),
        TestClient::new("two", &[REDIRECT, "https://app.example.com/other"]),
        TestClient::new("pattern", &["https://*.preview.example.com/cb"]),
        TestClient::new("query", &["https://app.example.com/cb?tenant=a&iss=stale"]),
        TestClient::new("loopback", &["http://127.0.0.1/callback"]),
        TestClient::new("none", &[]),
        TestClient {
            grants: vec![GrantType::ClientCredentials],
            ..TestClient::new("machine", &[REDIRECT])
        },
    ] {
        memory.clients.add(client, None, None).unwrap();
    }
    let resolver = StaticResolver::new(memory);
    let context = block_on(
        <StaticResolver<MemoryContext<App>> as udibo_oauth2::services::Resolver<App>>::resolve(
            &resolver,
            &http::Request::new(()).into_parts().0,
        ),
    )
    .unwrap();
    let mut builder = AuthorizationServer::builder(resolver).clock(clock.clone());
    if !options.no_grant {
        let mut grant = AuthorizationCodeGrant::new()
            .with_clock(clock)
            .with_require_pkce(!options.optional_pkce);
        if let Some(asked) = options.policy {
            grant = grant.with_resource_indicators(Policy(asked));
        }
        builder = builder.authorization_code(grant);
    }
    if options.public_suffix {
        builder = builder.is_public_suffix(|domain| domain == "example.com");
    }
    if let Some(values) = options.prompt_values {
        builder = builder.prompt_values_supported(values);
    }
    if let Some(max) = options.max_body_bytes {
        builder = builder.max_body_bytes(max);
    }
    Fixture {
        server: builder.build().unwrap(),
        context,
    }
}

fn fixture() -> Fixture {
    fixture_with(Options::default())
}

fn challenge() -> String {
    generate_code_challenge(VERIFIER)
}

/// A complete authorization request for `app`, with `extra` appended.
fn query(extra: &str) -> String {
    format!(
        "response_type=code&client_id=app&redirect_uri={}&state=xyz&scope=read&code_challenge={}&code_challenge_method=S256{extra}",
        encode(REDIRECT),
        challenge()
    )
}

fn encode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

fn get(query: &str) -> Request {
    http::Request::builder()
        .method(Method::GET)
        .uri(format!("{ISSUER}/authorize?{query}"))
        .body(Bytes::new())
        .unwrap()
}

fn post(uri_query: &str, body: &str, content_type: &str) -> Request {
    let uri = if uri_query.is_empty() {
        format!("{ISSUER}/authorize")
    } else {
        format!("{ISSUER}/authorize?{uri_query}")
    };
    http::Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(CONTENT_TYPE, content_type)
        .header(CONTENT_LENGTH, body.len())
        .header("x-trace", "kept")
        .body(Bytes::from(body.to_owned()))
        .unwrap()
}

fn authorize(fixture: &Fixture, request: &Request, sign_in: &SignInHook) -> Response {
    block_on(
        fixture
            .server
            .handle_authorize_request(request, sign_in, None),
    )
}

fn authorize_with_consent(
    fixture: &Fixture,
    request: &Request,
    sign_in: &SignInHook,
    consent: &ConsentHook,
) -> Response {
    block_on(
        fixture
            .server
            .handle_authorize_request(request, sign_in, Some(consent)),
    )
}

fn user() -> SignInHook {
    SignInHook::new(SignIn::user())
}

/// The redirect's URL, after checking it is a no-store 302.
fn location(response: &Response) -> Url {
    assert_eq!(response.status(), StatusCode::FOUND, "{response:?}");
    assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    Url::parse(response.headers()[LOCATION].to_str().unwrap()).unwrap()
}

fn param(url: &Url, name: &str) -> Option<String> {
    url.query_pairs()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

fn params(url: &Url) -> Vec<(String, String)> {
    url.query_pairs().into_owned().collect()
}

/// Asserts a redirect carries `error` with `description`, the state and
/// the issuer, and no code.
fn assert_error_redirect(response: &Response, error: &str, description: &str) {
    let url = location(response);
    assert_eq!(param(&url, "error").as_deref(), Some(error), "{url}");
    assert_eq!(
        param(&url, "error_description").as_deref(),
        Some(description),
        "{url}"
    );
    assert_eq!(param(&url, "iss").as_deref(), Some(ISSUER));
    assert_eq!(param(&url, "code"), None);
}

/// Asserts an error answered by the endpoint itself.
fn assert_endpoint_error(response: &Response, status: StatusCode, error: &str, description: &str) {
    assert_eq!(response.status(), status, "{response:?}");
    assert!(response.headers().get(LOCATION).is_none());
    let body: Value = serde_json::from_slice(response.body()).unwrap();
    assert_eq!(body["error"], error);
    assert_eq!(body["error_description"], description);
}

fn code_of(response: &Response) -> String {
    param(&location(response), "code").expect("a code")
}

fn stored(fixture: &Fixture, code: &str) -> udibo_oauth2::models::AuthorizationCode<App> {
    block_on(fixture.context.codes.get(code))
        .unwrap()
        .expect("the code is stored")
}

mod issuing {
    use super::*;

    #[test]
    fn redirects_with_a_code_the_state_and_the_issuer() {
        let fixture = fixture();
        let response = authorize(&fixture, &get(&query("")), &user());

        let url = location(&response);
        assert_eq!(
            url.as_str().split('?').next(),
            Some(REDIRECT),
            "the redirect goes to the registered URI"
        );
        let names: Vec<_> = params(&url).into_iter().map(|(name, _)| name).collect();
        assert_eq!(names, ["state", "code", "iss"]);
        assert_eq!(param(&url, "state").as_deref(), Some("xyz"));
        assert_eq!(param(&url, "iss").as_deref(), Some(ISSUER));
    }

    #[test]
    fn saves_the_code_with_what_the_request_named() {
        let fixture = fixture();
        let response = authorize(&fixture, &get(&query("&nonce=n-1")), &user());

        let code = stored(&fixture, &code_of(&response));
        assert_eq!(code.client.id, "app");
        assert_eq!(code.user.0, "user-1");
        assert_eq!(
            code.scope.map(|scope| scope.to_string()).as_deref(),
            Some("read")
        );
        assert_eq!(code.redirect_uri.as_deref(), Some(REDIRECT));
        assert_eq!(code.challenge.as_deref(), Some(challenge().as_str()));
        assert_eq!(code.challenge_method.as_deref(), Some("S256"));
        assert_eq!(code.nonce.as_deref(), Some("n-1"));
        assert_eq!(
            code.authentication_context
                .as_ref()
                .and_then(|context| context.auth_time),
            Some(START)
        );
        assert_eq!(code.resource, None);
    }

    #[test]
    fn issues_a_code_the_token_endpoint_redeems() {
        let fixture = fixture();
        let code = code_of(&authorize(&fixture, &get(&query("")), &user()));
        let body = format!(
            "grant_type=authorization_code&code={code}&redirect_uri={}&code_verifier={VERIFIER}&client_id=app",
            encode(REDIRECT)
        );
        let request = http::Request::builder()
            .method(Method::POST)
            .uri(format!("{ISSUER}/token"))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Bytes::from(body))
            .unwrap();

        let response = block_on(fixture.server.handle_token_request(&request));

        assert_eq!(response.status(), StatusCode::OK, "{response:?}");
        let body: Value = serde_json::from_slice(response.body()).unwrap();
        assert!(body["access_token"].is_string());
        assert_eq!(body["scope"], "read");
    }

    #[test]
    fn hands_the_sign_in_hook_the_validated_request() {
        let fixture = fixture();
        let sign_in = user();
        authorize(
            &fixture,
            &get(&query(
                "&prompt=login+consent&max_age=300&acr_values=urn%3Aa+urn%3Ab",
            )),
            &sign_in,
        );

        let seen = sign_in.seen();
        assert_eq!(seen.method, "GET");
        assert_eq!(seen.client, "app");
        assert_eq!(seen.requested_scope.as_deref(), Some("read"));
        assert_eq!(seen.redirect_uri, REDIRECT);
        assert_eq!(seen.prompt, ["login", "consent"]);
        assert_eq!(seen.max_age, Some(300));
        assert_eq!(seen.acr_values, ["urn:a", "urn:b"]);
        assert_eq!(seen.resource, None);
    }

    #[test]
    fn uses_the_only_registered_redirect_uri_when_the_request_names_none() {
        let fixture = fixture();
        let query = format!(
            "response_type=code&client_id=app&state=xyz&code_challenge={}",
            challenge()
        );
        let response = authorize(&fixture, &get(&query), &user());

        let url = location(&response);
        assert!(url.as_str().starts_with(REDIRECT));
        let code = stored(&fixture, &param(&url, "code").unwrap());
        assert_eq!(
            code.redirect_uri, None,
            "the token request need not repeat it"
        );
    }

    #[test]
    fn redirects_to_the_requested_loopback_port() {
        let fixture = fixture();
        let redirect = "http://127.0.0.1:53211/callback";
        let query = format!(
            "response_type=code&client_id=loopback&redirect_uri={}&state=xyz&code_challenge={}",
            encode(redirect),
            challenge()
        );
        let url = location(&authorize(&fixture, &get(&query), &user()));
        assert!(url.as_str().starts_with(redirect), "{url}");
    }

    #[test]
    fn keeps_the_registered_query_and_replaces_its_iss() {
        let fixture = fixture();
        let query = format!(
            "response_type=code&client_id=query&state=xyz&code_challenge={}",
            challenge()
        );
        let url = location(&authorize(&fixture, &get(&query), &user()));
        let names: Vec<_> = params(&url).into_iter().map(|(name, _)| name).collect();
        assert_eq!(names, ["tenant", "iss", "state", "code"]);
        assert_eq!(param(&url, "tenant").as_deref(), Some("a"));
        assert_eq!(param(&url, "iss").as_deref(), Some(ISSUER));
    }

    #[test]
    fn sends_no_iss_without_an_issuer() {
        let fixture = fixture_with(Options {
            no_issuer: true,
            ..Options::default()
        });
        let url = location(&authorize(&fixture, &get(&query("")), &user()));
        assert_eq!(param(&url, "iss"), None);
        assert!(param(&url, "code").is_some());
    }

    #[test]
    fn sends_no_iss_for_an_empty_issuer() {
        let fixture = fixture_with(Options {
            empty_issuer: true,
            ..Options::default()
        });
        let url = location(&authorize(&fixture, &get(&query("")), &user()));
        assert_eq!(param(&url, "iss"), None);
    }

    #[test]
    fn issues_a_code_for_an_empty_challenge_method() {
        let fixture = fixture();
        let query = format!(
            "response_type=code&client_id=app&state=xyz&code_challenge={}&code_challenge_method=",
            challenge()
        );
        let code = stored(
            &fixture,
            &code_of(&authorize(&fixture, &get(&query), &user())),
        );
        assert_eq!(code.challenge.as_deref(), Some(challenge().as_str()));
        assert_eq!(code.challenge_method, None);
    }

    #[test]
    fn matches_a_wildcard_registration_only_with_a_public_suffix_check() {
        let redirect = "https://pr-7.preview.example.com/cb";
        let query = format!(
            "response_type=code&client_id=pattern&redirect_uri={}&state=xyz&code_challenge={}",
            encode(redirect),
            challenge()
        );
        let without = fixture();
        assert_endpoint_error(
            &authorize(&without, &get(&query), &user()),
            StatusCode::BAD_REQUEST,
            "unauthorized_client",
            "redirect_uri not authorized",
        );
        let with = fixture_with(Options {
            public_suffix: true,
            ..Options::default()
        });
        let url = location(&authorize(&with, &get(&query), &user()));
        assert!(url.as_str().starts_with(redirect), "{url}");
    }
}

mod before_the_redirect_is_verified {
    use super::*;

    fn request(query: &str) -> Response {
        authorize(&fixture(), &get(query), &user())
    }

    #[test]
    fn requires_client_id() {
        assert_endpoint_error(
            &request("response_type=code&state=xyz"),
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "client_id parameter required",
        );
    }

    #[test]
    fn refuses_an_unknown_client() {
        assert_endpoint_error(
            &request("response_type=code&client_id=nobody&state=xyz"),
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "client not found",
        );
    }

    #[test]
    fn refuses_a_client_without_the_code_grant() {
        assert_endpoint_error(
            &request("response_type=code&client_id=machine&state=xyz"),
            StatusCode::BAD_REQUEST,
            "unauthorized_client",
            "client is not authorized to use the authorization_code grant type",
        );
    }

    #[test]
    fn refuses_a_client_with_no_redirect_uri() {
        assert_endpoint_error(
            &request("response_type=code&client_id=none&state=xyz"),
            StatusCode::BAD_REQUEST,
            "unauthorized_client",
            "no authorized redirect_uri",
        );
    }

    #[test]
    fn refuses_an_unregistered_redirect_uri() {
        assert_endpoint_error(
            &request(&format!(
                "response_type=code&client_id=app&state=xyz&redirect_uri={}",
                encode("https://evil.example.com/callback")
            )),
            StatusCode::BAD_REQUEST,
            "unauthorized_client",
            "redirect_uri not authorized",
        );
    }

    #[test]
    fn requires_redirect_uri_when_several_are_registered() {
        assert_endpoint_error(
            &request("response_type=code&client_id=two&state=xyz"),
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "redirect_uri required when more than one redirect_uri is registered",
        );
    }

    #[test]
    fn requires_redirect_uri_when_the_only_registration_is_a_pattern() {
        assert_endpoint_error(
            &request("response_type=code&client_id=pattern&state=xyz"),
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "redirect_uri required when every registered redirect_uri is a pattern",
        );
    }

    #[test]
    fn refuses_a_repeated_single_valued_parameter() {
        assert_endpoint_error(
            &request(&query("&state=again")),
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "state parameter must not be repeated",
        );
    }

    #[test]
    fn answers_server_error_without_a_code_grant() {
        let fixture = fixture_with(Options {
            no_grant: true,
            ..Options::default()
        });
        let response = authorize(&fixture, &get(&query("")), &user());
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body: Value = serde_json::from_slice(response.body()).unwrap();
        assert_eq!(body["error"], "server_error");
        assert!(
            !String::from_utf8_lossy(response.body()).contains("missing authorization code grant"),
            "a 5xx description stays internal"
        );
    }

    #[test]
    fn returns_the_error_from_the_try_variant() {
        let fixture = fixture();
        let error = block_on(fixture.server.try_handle_authorize_request(
            &get("response_type=code&state=xyz"),
            &user(),
            None,
        ))
        .unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidRequest);
    }
}

mod reported_to_the_redirect {
    use super::*;

    fn request(query: &str) -> Response {
        authorize(&fixture(), &get(query), &user())
    }

    #[test]
    fn requires_state_and_sends_none_back() {
        let response = request(&format!(
            "response_type=code&client_id=app&code_challenge={}",
            challenge()
        ));
        assert_error_redirect(&response, "invalid_request", "state required");
        assert_eq!(param(&location(&response), "state"), None);
    }

    #[test]
    fn refuses_a_request_object() {
        let response = request(&query("&request=eyJ"));
        assert_error_redirect(
            &response,
            "request_not_supported",
            "request objects are not supported",
        );
        assert_eq!(param(&location(&response), "state").as_deref(), Some("xyz"));
    }

    #[test]
    fn refuses_a_request_uri() {
        assert_error_redirect(
            &request(&query("&request_uri=urn%3Aexample")),
            "request_uri_not_supported",
            "request_uri is not supported",
        );
    }

    #[test]
    fn requires_response_type() {
        assert_error_redirect(
            &request(&format!(
                "client_id=app&state=xyz&code_challenge={}",
                challenge()
            )),
            "invalid_request",
            "response_type required",
        );
    }

    #[test]
    fn refuses_a_response_type_other_than_code() {
        assert_error_redirect(
            &request(&format!(
                "response_type=token&client_id=app&state=xyz&code_challenge={}",
                challenge()
            )),
            "unsupported_response_type",
            "response_type not supported",
        );
    }

    #[test]
    fn requires_a_challenge_by_default() {
        assert_error_redirect(
            &request("response_type=code&client_id=app&state=xyz"),
            "invalid_request",
            "code_challenge required (PKCE is required for this grant)",
        );
    }

    #[test]
    fn requires_a_challenge_with_a_method() {
        let fixture = fixture_with(Options {
            optional_pkce: true,
            ..Options::default()
        });
        assert_error_redirect(
            &authorize(
                &fixture,
                &get("response_type=code&client_id=app&state=xyz&code_challenge_method=S256"),
                &user(),
            ),
            "invalid_request",
            "code_challenge required when code_challenge_method is set",
        );
    }

    #[test]
    fn issues_a_code_without_a_challenge_when_pkce_is_optional() {
        let fixture = fixture_with(Options {
            optional_pkce: true,
            ..Options::default()
        });
        let response = authorize(
            &fixture,
            &get("response_type=code&client_id=app&state=xyz"),
            &user(),
        );
        assert_eq!(stored(&fixture, &code_of(&response)).challenge, None);
    }

    #[test]
    fn refuses_a_method_the_grant_does_not_allow() {
        assert_error_redirect(
            &request(&format!(
                "response_type=code&client_id=app&state=xyz&code_challenge={}&code_challenge_method=plain",
                challenge()
            )),
            "invalid_request",
            "unsupported code_challenge_method",
        );
    }

    #[test]
    fn refuses_a_malformed_challenge() {
        assert_error_redirect(
            &request("response_type=code&client_id=app&state=xyz&code_challenge=short"),
            "invalid_request",
            "code_challenge must be 43-128 characters using [A-Z] / [a-z] / [0-9] / - / . / _ / ~",
        );
    }

    #[test]
    fn refuses_an_unsupported_prompt_value() {
        assert_error_redirect(
            &request(&query("&prompt=select_account")),
            "invalid_request",
            "prompt value not supported",
        );
    }

    #[test]
    fn accepts_only_the_configured_prompt_values() {
        let fixture = fixture_with(Options {
            prompt_values: Some(vec!["none".to_owned(), "select_account".to_owned()]),
            ..Options::default()
        });
        let response = authorize(&fixture, &get(&query("&prompt=login")), &user());
        assert_error_redirect(&response, "invalid_request", "prompt value not supported");
        let response = authorize(&fixture, &get(&query("&prompt=select_account")), &user());
        assert!(param(&location(&response), "code").is_some());
    }

    #[test]
    fn forwards_the_errors_uri() {
        let response = authorize(
            &fixture(),
            &get(&query("")),
            &SignInHook::new(SignIn::FailWithUri),
        );
        assert_error_redirect(&response, "access_denied", "account locked");
        assert_eq!(
            param(&location(&response), "error_uri").as_deref(),
            Some("https://docs.example.com/locked")
        );
    }

    #[test]
    fn answers_a_plain_hook_failure_as_a_server_error_redirect_without_its_text() {
        let fixture = fixture();
        for sign_in in [SignIn::Crash, SignIn::Upstream] {
            let response = authorize(&fixture, &get(&query("")), &SignInHook::new(sign_in));
            assert_hidden_server_error_redirect(&response);
        }
        let response = authorize_with_consent(
            &fixture,
            &get(&query("&prompt=consent")),
            &user(),
            &ConsentHook::new(Answer::Crash),
        );
        assert_hidden_server_error_redirect(&response);
    }

    #[derive(Clone)]
    struct BrokenResolver {
        unknown_tenant: bool,
        calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait]
    impl udibo_oauth2::services::Resolver<App> for BrokenResolver {
        type Context = Context;

        async fn resolve(&self, _request: &http::request::Parts) -> Result<Context, ServiceError> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.unknown_tenant {
                return Err(
                    OAuth2Error::new(ErrorCode::InvalidRequest, "unknown tenant")
                        .with_status(StatusCode::NOT_FOUND)
                        .into(),
                );
            }
            Err(std::io::Error::other(MARKER).into())
        }
    }

    fn authorize_through(resolver: &BrokenResolver) -> Response {
        let server = AuthorizationServer::builder(resolver.clone())
            .authorization_code(AuthorizationCodeGrant::new())
            .build()
            .unwrap();
        block_on(server.handle_authorize_request(
            &get(&query("")),
            &SignInHook::new(SignIn::user()),
            None,
        ))
    }

    #[test]
    fn answers_a_resolver_failure_locally_once_without_redirecting_or_its_text() {
        let resolver = BrokenResolver {
            unknown_tenant: false,
            calls: Arc::default(),
        };
        let response = authorize_through(&resolver);
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(response.headers().get(LOCATION).is_none(), "{response:?}");
        assert!(!format!("{response:?}").contains(MARKER));
        assert!(!String::from_utf8_lossy(response.body()).contains(MARKER));
        assert_eq!(resolver.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn answers_a_resolvers_deliberate_unknown_tenant_as_itself_without_redirecting() {
        let resolver = BrokenResolver {
            unknown_tenant: true,
            calls: Arc::default(),
        };
        let response = authorize_through(&resolver);
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert!(response.headers().get(LOCATION).is_none(), "{response:?}");
        assert_eq!(resolver.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn hides_a_server_error_description_and_keeps_the_state() {
        let fixture = fixture();
        let response = authorize(&fixture, &get(&query("")), &SignInHook::new(SignIn::Fail));
        let url = location(&response);
        assert_eq!(
            param(&url, "error").as_deref(),
            Some("temporarily_unavailable")
        );
        assert_ne!(
            param(&url, "error_description").as_deref(),
            Some("secret detail of the outage")
        );
        assert_eq!(param(&url, "state").as_deref(), Some("xyz"));
    }
}

mod signing_in {
    use super::*;

    #[test]
    fn sends_the_hooks_page() {
        let response = authorize(&fixture(), &get(&query("")), &SignInHook::new(SignIn::Page));
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.body(), "sign in");
    }

    #[test]
    fn answers_login_required_for_a_page_under_prompt_none() {
        assert_error_redirect(
            &authorize(
                &fixture(),
                &get(&query("&prompt=none")),
                &SignInHook::new(SignIn::Page),
            ),
            "login_required",
            "the user must sign in",
        );
    }

    #[test]
    fn answers_access_denied_when_the_hook_denies() {
        assert_error_redirect(
            &authorize(&fixture(), &get(&query("")), &SignInHook::new(SignIn::Deny)),
            "access_denied",
            "authentication required",
        );
    }

    #[test]
    fn requires_a_fresh_sign_in_for_prompt_login() {
        assert_error_redirect(
            &authorize(&fixture(), &get(&query("&prompt=login")), &user()),
            "login_required",
            "prompt=login requires the user to authenticate again",
        );
        let fresh = SignInHook::new(SignIn::User {
            authorized_scope: None,
            auth_time: Some(START),
            reauthenticated: true,
        });
        assert!(
            param(
                &location(&authorize(
                    &fixture(),
                    &get(&query("&prompt=login")),
                    &fresh
                )),
                "code"
            )
            .is_some()
        );
    }

    #[test]
    fn refuses_an_authentication_older_than_max_age() {
        let stale = SignInHook::new(SignIn::User {
            authorized_scope: None,
            auth_time: Some(START - 301),
            reauthenticated: false,
        });
        assert_error_redirect(
            &authorize(&fixture(), &get(&query("&max_age=300")), &stale),
            "login_required",
            "the user's last authentication is older than max_age",
        );
    }
}

mod consenting {
    use super::*;

    fn signed_in(authorized_scope: Option<&'static str>) -> SignInHook {
        SignInHook::new(SignIn::User {
            authorized_scope,
            auth_time: Some(START),
            reauthenticated: false,
        })
    }

    #[test]
    fn issues_without_a_consent_hook() {
        let fixture = fixture();
        assert!(
            param(
                &location(&authorize(&fixture, &get(&query("")), &user())),
                "code"
            )
            .is_some()
        );
    }

    #[test]
    fn asks_when_the_user_has_no_consented_scope() {
        let fixture = fixture();
        let consent = ConsentHook::new(Answer::Approve(None));
        let response =
            authorize_with_consent(&fixture, &get(&query("")), &signed_in(None), &consent);
        assert_eq!(consent.asked(), [Some("read".to_owned())]);
        assert!(param(&location(&response), "code").is_some());
    }

    #[test]
    fn skips_the_hook_when_the_consented_scope_covers_the_request() {
        let consent = ConsentHook::new(Answer::Deny);
        let response = authorize_with_consent(
            &fixture(),
            &get(&query("")),
            &signed_in(Some("read write")),
            &consent,
        );
        assert!(consent.asked().is_empty());
        assert!(param(&location(&response), "code").is_some());
    }

    #[test]
    fn asks_when_the_request_exceeds_the_consented_scope() {
        let consent = ConsentHook::new(Answer::Approve(None));
        authorize_with_consent(
            &fixture(),
            &get(&query("").replace("scope=read", "scope=read+write")),
            &signed_in(Some("read")),
            &consent,
        );
        assert_eq!(consent.asked(), [Some("read write".to_owned())]);
    }

    #[test]
    fn asks_under_prompt_consent_even_when_covered() {
        let consent = ConsentHook::new(Answer::Approve(None));
        authorize_with_consent(
            &fixture(),
            &get(&query("&prompt=consent")),
            &signed_in(Some("read")),
            &consent,
        );
        assert_eq!(consent.asked().len(), 1);
    }

    #[test]
    fn answers_consent_required_for_prompt_consent_without_a_hook() {
        assert_error_redirect(
            &authorize(&fixture(), &get(&query("&prompt=consent")), &user()),
            "consent_required",
            "prompt=consent requires a consent handler",
        );
    }

    #[test]
    fn issues_the_scope_the_user_approved() {
        let fixture = fixture();
        let consent = ConsentHook::new(Answer::Approve(Some("profile")));
        let response =
            authorize_with_consent(&fixture, &get(&query("")), &signed_in(None), &consent);
        let code = stored(&fixture, &code_of(&response));
        assert_eq!(
            code.scope.map(|scope| scope.to_string()).as_deref(),
            Some("profile")
        );
    }

    #[test]
    fn keeps_the_accepted_scope_when_the_approval_names_none() {
        let fixture = fixture();
        let consent = ConsentHook::new(Answer::Approve(None));
        let response =
            authorize_with_consent(&fixture, &get(&query("")), &signed_in(None), &consent);
        let code = stored(&fixture, &code_of(&response));
        assert_eq!(
            code.scope.map(|scope| scope.to_string()).as_deref(),
            Some("read")
        );
    }

    #[test]
    fn answers_access_denied_when_the_user_refuses() {
        assert_error_redirect(
            &authorize_with_consent(
                &fixture(),
                &get(&query("")),
                &signed_in(None),
                &ConsentHook::new(Answer::Deny),
            ),
            "access_denied",
            "user denied consent",
        );
    }

    #[test]
    fn sends_the_consent_page() {
        let response = authorize_with_consent(
            &fixture(),
            &get(&query("")),
            &signed_in(None),
            &ConsentHook::new(Answer::Page),
        );
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.body(), "consent");
    }

    #[test]
    fn answers_consent_required_for_a_page_under_prompt_none() {
        assert_error_redirect(
            &authorize_with_consent(
                &fixture(),
                &get(&query("&prompt=none")),
                &signed_in(None),
                &ConsentHook::new(Answer::Page),
            ),
            "consent_required",
            "the user must consent",
        );
    }
}

mod resources {
    use super::*;

    fn with_policy() -> (Fixture, Asked) {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let fixture = fixture_with(Options {
            policy: Some(asked.clone()),
            ..Options::default()
        });
        (fixture, asked)
    }

    #[test]
    fn binds_the_accepted_resource_to_the_code() {
        let (fixture, asked) = with_policy();
        let sign_in = user();
        let response = authorize(
            &fixture,
            &get(&query(&format!("&resource={}", encode(RESOURCE)))),
            &sign_in,
        );

        assert_eq!(
            stored(&fixture, &code_of(&response)).resource.as_deref(),
            Some(RESOURCE)
        );
        assert_eq!(sign_in.seen().resource.as_deref(), Some(RESOURCE));
        assert_eq!(
            *asked.lock().unwrap(),
            [(
                Some(RESOURCE.to_owned()),
                Some("read".to_owned()),
                "authorization_code".to_owned()
            )]
        );
    }

    #[test]
    fn consults_the_policy_when_no_resource_is_named() {
        let (fixture, asked) = with_policy();
        let response = authorize(&fixture, &get(&query("")), &user());
        assert_eq!(stored(&fixture, &code_of(&response)).resource, None);
        assert_eq!(asked.lock().unwrap().len(), 1);
    }

    #[test]
    fn answers_invalid_target_for_a_refused_resource() {
        let (fixture, _) = with_policy();
        assert_error_redirect(
            &authorize(
                &fixture,
                &get(&query("&resource=https%3A%2F%2Fother.example.com%2F")),
                &user(),
            ),
            "invalid_target",
            "invalid resource",
        );
    }

    #[test]
    fn answers_invalid_target_for_a_repeated_resource() {
        let (fixture, _) = with_policy();
        let response = authorize(
            &fixture,
            &get(&query(&format!(
                "&resource={0}&resource={0}",
                encode(RESOURCE)
            ))),
            &user(),
        );
        assert_eq!(
            param(&location(&response), "error").as_deref(),
            Some("invalid_target")
        );
    }

    #[test]
    fn ignores_resource_without_resource_indicators() {
        let fixture = fixture();
        let sign_in = user();
        let response = authorize(
            &fixture,
            &get(&query(&format!("&resource={}", encode(RESOURCE)))),
            &sign_in,
        );
        assert_eq!(stored(&fixture, &code_of(&response)).resource, None);
        assert_eq!(sign_in.seen().resource, None);
    }
}

mod posted_requests {
    use super::*;

    const FORM: &str = "application/x-www-form-urlencoded";

    #[test]
    fn handles_a_form_post_as_its_get_form() {
        let fixture = fixture();
        let sign_in = user();
        let response = authorize(&fixture, &post("", &query(""), FORM), &sign_in);

        assert!(param(&location(&response), "code").is_some());
        let seen = sign_in.seen();
        assert_eq!(seen.method, "GET");
        assert_eq!(seen.content_type, None, "body framing headers are dropped");
        let uri = Url::parse(&seen.uri).unwrap();
        assert_eq!(param(&uri, "client_id").as_deref(), Some("app"));
        assert_eq!(param(&uri, "state").as_deref(), Some("xyz"));
    }

    #[test]
    fn appends_the_body_after_the_query_the_uri_had() {
        let fixture = fixture();
        let converted = fixture
            .server
            .authorize_request_as_get(&post("ui=dark", &query(""), FORM))
            .unwrap()
            .unwrap();
        let uri = Url::parse(&converted.uri().to_string()).unwrap();
        assert_eq!(params(&uri)[0], ("ui".to_owned(), "dark".to_owned()));
        assert_eq!(param(&uri, "client_id").as_deref(), Some("app"));
        assert_eq!(converted.headers()["x-trace"], "kept");
        assert!(converted.headers().get(CONTENT_LENGTH).is_none());
        assert!(converted.body().is_empty());
    }

    #[test]
    fn re_encodes_the_uris_query_as_one_form_query() {
        let converted = fixture()
            .server
            .authorize_request_as_get(&post("a=b%20c+d", "client_id=app", FORM))
            .unwrap()
            .unwrap();
        assert_eq!(converted.uri().query(), Some("a=b+c+d&client_id=app"));
    }

    #[test]
    fn keeps_repeated_headers_and_the_http_version() {
        let mut request = post("", &query(""), FORM);
        request
            .headers_mut()
            .append("x-trace", "second".parse().unwrap());
        *request.version_mut() = http::Version::HTTP_2;
        let converted = fixture()
            .server
            .authorize_request_as_get(&request)
            .unwrap()
            .unwrap();
        assert_eq!(converted.headers().get_all("x-trace").iter().count(), 2);
        assert_eq!(converted.version(), http::Version::HTTP_2);
    }

    #[test]
    fn accepts_a_form_content_type_in_any_case_and_with_parameters() {
        for content_type in [
            "Application/X-WWW-Form-Urlencoded",
            " application/x-www-form-urlencoded ; charset=utf-8",
        ] {
            let response = authorize(&fixture(), &post("", &query(""), content_type), &user());
            assert!(
                param(&location(&response), "code").is_some(),
                "{content_type}"
            );
        }
    }

    #[test]
    fn refuses_a_content_type_that_only_mentions_a_form() {
        for content_type in [
            "text/plain; x=application/x-www-form-urlencoded",
            "application/x-www-form-urlencodedx",
        ] {
            assert_endpoint_error(
                &authorize(&fixture(), &post("", &query(""), content_type), &user()),
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "content-type header must be application/x-www-form-urlencoded",
            );
        }
    }

    #[test]
    fn serves_a_post_whose_uri_names_the_client_from_its_query() {
        let fixture = fixture();
        let sign_in = user();
        let response = authorize(&fixture, &post(&query(""), "approve=yes", FORM), &sign_in);

        assert!(param(&location(&response), "code").is_some());
        assert_eq!(sign_in.seen().method, "POST");
        assert!(
            fixture
                .server
                .authorize_request_as_get(&post(&query(""), "approve=yes", FORM))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn leaves_a_get_as_it_is() {
        assert!(
            fixture()
                .server
                .authorize_request_as_get(&get(&query("")))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn refuses_a_post_body_that_is_not_form_encoded() {
        assert_endpoint_error(
            &authorize(&fixture(), &post("", "{}", "application/json"), &user()),
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "content-type header must be application/x-www-form-urlencoded",
        );
    }

    #[test]
    fn refuses_a_post_body_past_max_body_bytes() {
        let fixture = fixture_with(Options {
            max_body_bytes: Some(16),
            ..Options::default()
        });
        let response = authorize(&fixture, &post("", &query(""), FORM), &user());
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let body: Value = serde_json::from_slice(response.body()).unwrap();
        assert_eq!(body["error"], "invalid_request");
    }
}
