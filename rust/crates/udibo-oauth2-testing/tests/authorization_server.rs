//! The authorization server's token, revocation and metadata endpoints over
//! the in-memory stores, with a test grant standing in for the built-in
//! ones.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests fail by panicking"
)]

use std::borrow::Cow;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use futures_executor::block_on;
use http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, PRAGMA, WWW_AUTHENTICATE};
use http::request::Parts;
use http::{Method, StatusCode};
use serde_json::{Value, json};
use udibo_oauth2::authorization::grants::ClientCredentialsGrant;
use udibo_oauth2::authorization::{
    AuthenticatedClient, AuthorizationServer, Grant, IssuedToken, OnRotatedOutRevocation,
    RotatedOutRevocation, ServerContext, TokenBinding, TokenRequest,
};
use udibo_oauth2::basic_auth::encode_basic_auth;
use udibo_oauth2::clock::Clock;
use udibo_oauth2::error::{ErrorCode, OAuth2Error, ServiceError};
use udibo_oauth2::models::GrantType;
use udibo_oauth2::models::{Client, RefreshToken, Token, TokenConfirmation, User};
use udibo_oauth2::scope::BasicScope;
use udibo_oauth2::services::{
    RefreshTokenStore, Resolver, StaticResolver, TokenReader, TokenStore, async_trait,
};
use udibo_oauth2::{OAuth2Types, Request, Response};
use udibo_oauth2_testing::MemoryContext;

const ISSUER: &str = "https://auth.example.com";
const GRANT: &str = "urn:example:issue";

#[derive(Clone, Debug)]
struct TestClient {
    id: String,
    grants: Vec<GrantType>,
    dpop: bool,
}

impl Client for TestClient {
    fn id(&self) -> &str {
        &self.id
    }

    fn grants(&self) -> &[GrantType] {
        &self.grants
    }

    fn dpop_bound_access_tokens(&self) -> bool {
        self.dpop
    }
}

#[derive(Clone, Debug)]
struct TestUser {
    id: String,
}

impl User for TestUser {
    fn id(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.id)
    }

    fn username(&self) -> Option<std::borrow::Cow<'_, str>> {
        Some(std::borrow::Cow::Borrowed(&self.id))
    }
}

#[derive(Clone, Debug)]
struct App;

impl OAuth2Types for App {
    type Client = TestClient;
    type User = TestUser;
    type Scope = BasicScope;
}

type Context = Arc<MemoryContext<App>>;

#[derive(Debug)]
struct At(SystemTime);

impl Clock for At {
    fn now(&self) -> SystemTime {
        self.0
    }
}

fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)
}

/// Issues a token to the authenticated client: with a refresh token and a
/// user when `refresh` is set, bound to `confirmation` when set.
struct IssueGrant {
    grant_type: GrantType,
    refresh: bool,
    expires: bool,
    confirmation: Option<TokenConfirmation>,
    issued_token_type: Option<&'static str>,
    calls: Arc<AtomicUsize>,
    seen_binding: Arc<Mutex<Option<Option<TokenBinding>>>>,
}

impl IssueGrant {
    fn new(grant_type: &str) -> Self {
        Self {
            grant_type: grant_type.parse().unwrap(),
            refresh: false,
            expires: true,
            confirmation: None,
            issued_token_type: None,
            calls: Arc::new(AtomicUsize::new(0)),
            seen_binding: Arc::new(Mutex::new(None)),
        }
    }
}

#[async_trait]
impl Grant<App, Context> for IssueGrant {
    fn grant_type(&self) -> &GrantType {
        &self.grant_type
    }

    fn issues_id_token(&self) -> bool {
        false
    }

    fn issued_token_type(&self) -> Option<&str> {
        self.issued_token_type
    }

    fn singleton_parameters(&self) -> &[&str] {
        &["scope"]
    }

    async fn token(
        &self,
        request: &TokenRequest<'_>,
        context: &Context,
        client: &AuthenticatedClient<App>,
        binding: Option<&TokenBinding>,
    ) -> Result<IssuedToken<App>, OAuth2Error> {
        let calls = self.calls.fetch_add(1, Ordering::SeqCst);
        *self.seen_binding.lock().unwrap() = Some(binding.cloned());
        let mut token = Token::new(format!("access-{calls}"), client.client.clone());
        if self.expires {
            token.access_token_expires_at = Some(now() + Duration::from_secs(3600));
        }
        token.scope = request
            .form
            .get("scope")
            .map(|scope| scope.parse::<BasicScope>())
            .transpose()?;
        token.confirmation = self.confirmation.clone();
        let store = context.token_store();
        if !self.refresh {
            return Ok(IssuedToken::Access(store.save(token).await?));
        }
        token.user = Some(user());
        let mut refresh = RefreshToken::new(token, format!("refresh-{calls}"));
        refresh.family_id = Some(format!("family-{calls}"));
        refresh.family_created_at = Some(now());
        Ok(IssuedToken::WithRefresh(
            store.save_refresh_token(refresh).await?,
        ))
    }
}

fn user() -> TestUser {
    TestUser {
        id: "user-1".to_owned(),
    }
}

fn client(id: &str, grants: &[&str]) -> TestClient {
    TestClient {
        id: id.to_owned(),
        grants: grants
            .iter()
            .map(|grant| (*grant).parse::<GrantType>().unwrap())
            .collect(),
        dpop: false,
    }
}

/// A resolver that counts the requests it resolved.
struct Counting {
    inner: StaticResolver<MemoryContext<App>>,
    resolved: Arc<AtomicUsize>,
}

#[async_trait]
impl Resolver<App> for Counting {
    type Context = Context;

    async fn resolve(&self, request: &Parts) -> Result<Context, ServiceError> {
        self.resolved.fetch_add(1, Ordering::SeqCst);
        <StaticResolver<MemoryContext<App>> as Resolver<App>>::resolve(&self.inner, request).await
    }
}

struct Harness {
    context: Context,
    resolved: Arc<AtomicUsize>,
}

fn context_with(issuer: Option<&str>) -> MemoryContext<App> {
    let context = MemoryContext::<App>::with_clock(issuer, Arc::new(At(now())));
    context
        .clients
        .add(client("app", &[GRANT]), Some("secret"), None)
        .unwrap();
    context
        .clients
        .add(client("other", &[GRANT]), Some("other-secret"), None)
        .unwrap();
    context
        .clients
        .add(client("public", &[GRANT]), None, None)
        .unwrap();
    context
        .clients
        .add(client("no-grant", &[]), Some("secret"), None)
        .unwrap();
    context.users.add(user(), "password").unwrap();
    context
}

fn harness(
    grants: Vec<IssueGrant>,
    configure: impl FnOnce(
        udibo_oauth2::authorization::AuthorizationServerBuilder<App, Counting>,
    )
        -> udibo_oauth2::authorization::AuthorizationServerBuilder<App, Counting>,
) -> (AuthorizationServer<App, Counting>, Harness) {
    let inner = StaticResolver::new(context_with(Some(ISSUER)));
    let context = block_on(
        <StaticResolver<MemoryContext<App>> as Resolver<App>>::resolve(
            &inner,
            &http::Request::new(()).into_parts().0,
        ),
    )
    .unwrap();
    let resolved = Arc::new(AtomicUsize::new(0));
    let mut builder = AuthorizationServer::builder(Counting {
        inner,
        resolved: resolved.clone(),
    })
    .clock(Arc::new(At(now())));
    for grant in grants {
        builder = builder.grant(grant);
    }
    let server = configure(builder).build().unwrap();
    (server, Harness { context, resolved })
}

fn default_server() -> (AuthorizationServer<App, Counting>, Harness) {
    harness(vec![IssueGrant::new(GRANT)], |builder| builder)
}

fn post(body: &str) -> http::request::Builder {
    http::Request::builder()
        .method(Method::POST)
        .uri(format!("{ISSUER}/token"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(AUTHORIZATION, encode_basic_auth("app", "secret"))
        .extension(body.to_owned())
}

fn finish(builder: http::request::Builder) -> Request {
    let body = builder
        .extensions_ref()
        .and_then(|extensions| extensions.get::<String>().cloned())
        .unwrap_or_default();
    builder.body(Bytes::from(body)).unwrap()
}

fn form(body: &str) -> Request {
    finish(post(body))
}

fn json_body(response: &Response) -> Value {
    serde_json::from_slice(response.body()).unwrap()
}

fn assert_error(response: &Response, status: StatusCode, error: &str, description: &str) {
    assert_eq!(response.status(), status);
    let body = json_body(response);
    assert_eq!(body["error"], error, "{body}");
    assert_eq!(body["error_description"], description, "{body}");
}

fn assert_no_store(response: &Response) {
    assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    assert_eq!(response.headers()[PRAGMA], "no-cache");
}

mod build {
    use super::*;

    #[test]
    fn refuses_two_grants_for_one_grant_type() {
        let inner = StaticResolver::new(context_with(Some(ISSUER)));
        let error = AuthorizationServer::<App, _>::builder(inner)
            .grant(IssueGrant::new(GRANT))
            .grant(IssueGrant::new(GRANT))
            .build()
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::Server);
        assert_eq!(
            error.description(),
            Some("two grants use the grant type \"urn:example:issue\"; register one")
        );
    }

    #[test]
    fn refuses_a_realm_outside_printable_ascii() {
        let inner = StaticResolver::new(context_with(Some(ISSUER)));
        let error = AuthorizationServer::<App, _>::builder(inner)
            .realm("caf\u{e9}")
            .build()
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::Server);
    }

    #[test]
    fn refuses_a_zero_body_limit_and_an_invalid_cache_control() {
        let inner = StaticResolver::new(context_with(Some(ISSUER)));
        let error = AuthorizationServer::<App, _>::builder(inner.clone())
            .max_body_bytes(0)
            .build()
            .unwrap_err();
        assert_eq!(
            error.description(),
            Some("max_body_bytes must be a positive integer, got 0")
        );
        let error = AuthorizationServer::<App, _>::builder(inner)
            .discovery_cache_control("no-store\n")
            .build()
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::Server);
    }

    #[test]
    fn lists_grant_types_in_registration_order() {
        let (server, _) = harness(
            vec![IssueGrant::new("b"), IssueGrant::new("a")],
            |builder| builder,
        );
        assert_eq!(server.grant_types().collect::<Vec<_>>(), ["b", "a"]);
    }

    #[test]
    fn lists_built_in_slots_first_in_their_order() {
        let (server, _) = harness(vec![IssueGrant::new("b")], |builder| {
            builder.client_credentials(ClientCredentialsGrant::new())
        });
        assert_eq!(
            server.grant_types().collect::<Vec<_>>(),
            ["client_credentials", "b"]
        );
    }

    #[test]
    fn refuses_an_extra_grant_of_a_built_in_type() {
        for grant_type in GrantType::KNOWN {
            let inner = StaticResolver::new(context_with(Some(ISSUER)));
            let error = AuthorizationServer::<App, _>::builder(inner)
                .grant(IssueGrant::new(grant_type.as_str()))
                .build()
                .unwrap_err();
            assert_eq!(error.code(), ErrorCode::Server);
            assert_eq!(
                error.description().unwrap(),
                format!(
                    "the extra grant \"{grant_type}\" uses a built-in grant type; register it in its own slot"
                )
            );
        }
    }
}

mod token_endpoint {
    use super::*;

    #[test]
    fn issues_a_token_with_no_store_headers() {
        let (server, _) = default_server();
        let response = block_on(
            server.handle_token_request(&form(&format!("grant_type={GRANT}&scope=read%20write"))),
        );
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[CONTENT_TYPE],
            "application/json;charset=UTF-8"
        );
        assert_no_store(&response);
        assert_eq!(
            json_body(&response),
            json!({
                "token_type": "Bearer",
                "access_token": "access-0",
                "expires_in": 3600,
                "scope": "read write",
            })
        );
    }

    #[test]
    fn includes_the_refresh_token_and_issued_token_type() {
        let mut grant = IssueGrant::new(GRANT);
        grant.refresh = true;
        grant.issued_token_type = Some("urn:ietf:params:oauth:token-type:access_token");
        let (server, _) = harness(vec![grant], |builder| builder);
        let response = block_on(server.handle_token_request(&form(&format!("grant_type={GRANT}"))));
        let body = json_body(&response);
        assert_eq!(body["refresh_token"], "refresh-0", "{body}");
        assert_eq!(
            body["issued_token_type"],
            "urn:ietf:params:oauth:token-type:access_token"
        );
    }

    #[test]
    fn omits_expires_in_for_a_token_with_no_expiry() {
        let mut grant = IssueGrant::new(GRANT);
        grant.expires = false;
        let (server, _) = harness(vec![grant], |builder| builder);
        let response = block_on(server.handle_token_request(&form(&format!("grant_type={GRANT}"))));
        assert!(json_body(&response).get("expires_in").is_none());
    }

    #[test]
    fn rejects_a_request_that_is_not_post() {
        let (server, harness) = default_server();
        let request = finish(post(&format!("grant_type={GRANT}")).method(Method::GET));
        let response = block_on(server.handle_token_request(&request));
        assert_error(
            &response,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "method must be POST",
        );
        assert_no_store(&response);
        assert_eq!(harness.resolved.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn rejects_a_content_type_that_is_not_form_urlencoded() {
        let (server, _) = default_server();
        for content_type in ["application/json", "APPLICATION/X-WWW-FORM-URLENCODED"] {
            let request =
                finish(post(&format!("grant_type={GRANT}")).header(CONTENT_TYPE, content_type));
            let mut request = request;
            request
                .headers_mut()
                .insert(CONTENT_TYPE, content_type.parse().unwrap());
            let response = block_on(server.handle_token_request(&request));
            assert_error(
                &response,
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "content-type header must be application/x-www-form-urlencoded",
            );
        }
    }

    #[test]
    fn rejects_a_body_whose_media_type_is_not_a_form() {
        let (server, _) = default_server();
        let mut request = form(&format!("grant_type={GRANT}"));
        request.headers_mut().insert(
            CONTENT_TYPE,
            "text/plain; x=application/x-www-form-urlencoded"
                .parse()
                .unwrap(),
        );
        let response = block_on(server.handle_token_request(&request));
        assert_error(
            &response,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "body must be application/x-www-form-urlencoded",
        );
    }

    #[test]
    fn accepts_the_form_content_type_with_a_charset_in_any_case() {
        let (server, _) = default_server();
        let mut request = form(&format!("grant_type={GRANT}"));
        request.headers_mut().insert(
            CONTENT_TYPE,
            "application/x-www-form-urlencoded; Charset=UTF-8"
                .parse()
                .unwrap(),
        );
        let response = block_on(server.handle_token_request(&request));
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[test]
    fn reads_the_content_type_list_as_fetch_does() {
        let (server, _) = default_server();
        let cases = [
            ("text/plain, application/x-www-form-urlencoded", true),
            (
                "text/plain, application/x-www-form-urlencoded; charset=utf-8",
                true,
            ),
            ("application/x-www-form-urlencoded, */*", true),
            ("application/x-www-form-urlencoded, garbage", true),
            (
                "APPLICATION/X-WWW-FORM-URLENCODED; a=application/x-www-form-urlencoded",
                true,
            ),
            ("\tapplication/x-www-form-urlencoded\t", true),
            (
                "application/x-www-form-urlencoded; a=\"b, text/plain\"",
                true,
            ),
            (
                "application/x-www-form-urlencoded; charset=utf-8, text/plain",
                false,
            ),
            ("application/x-www-form-urlencoded/", false),
        ];
        for (content_type, accepted) in cases {
            let mut request = form(&format!("grant_type={GRANT}"));
            request
                .headers_mut()
                .insert(CONTENT_TYPE, content_type.parse().unwrap());
            let response = block_on(server.handle_token_request(&request));
            if accepted {
                assert_eq!(response.status(), StatusCode::OK, "{content_type}");
            } else {
                assert_error(
                    &response,
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "body must be application/x-www-form-urlencoded",
                );
            }
        }
    }

    #[test]
    fn joins_repeated_content_type_lines_into_one_list() {
        let (server, _) = default_server();
        let mut request = form(&format!("grant_type={GRANT}"));
        request.headers_mut().append(
            CONTENT_TYPE,
            "application/x-www-form-urlencoded".parse().unwrap(),
        );
        let response = block_on(server.handle_token_request(&request));
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[test]
    fn accepts_a_lowercase_post_as_fetch_normalizes_it() {
        let (server, _) = default_server();
        let request = finish(
            post(&format!("grant_type={GRANT}")).method(Method::from_bytes(b"post").unwrap()),
        );
        let response = block_on(server.handle_token_request(&request));
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[test]
    fn reads_a_body_exactly_at_the_limit() {
        let body = format!("grant_type={GRANT}");
        let limit = body.len();
        let (server, _) = harness(vec![IssueGrant::new(GRANT)], |builder| {
            builder.max_body_bytes(limit)
        });
        let response = block_on(server.handle_token_request(&form(&body)));
        assert_eq!(response.status(), StatusCode::OK);
        let response = block_on(server.handle_token_request(&form(&format!("{body}&"))));
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[test]
    fn does_not_challenge_a_whitespace_only_authorization_header() {
        let (server, _) = default_server();
        let mut request = form(&format!(
            "grant_type={GRANT}&client_id=app&client_secret=wrong"
        ));
        request
            .headers_mut()
            .insert(AUTHORIZATION, " \t ".parse().unwrap());
        let response = block_on(server.handle_token_request(&request));
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(response.headers().get(WWW_AUTHENTICATE).is_none());
    }

    #[test]
    fn refuses_a_body_past_the_limit_with_413_before_resolving() {
        let (server, harness) = harness(vec![IssueGrant::new(GRANT)], |builder| {
            builder.max_body_bytes(10)
        });
        let response = block_on(server.handle_token_request(&form(&format!("grant_type={GRANT}"))));
        assert_error(
            &response,
            StatusCode::PAYLOAD_TOO_LARGE,
            "invalid_request",
            "request body exceeds 10 bytes",
        );
        assert_eq!(harness.resolved.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn requires_grant_type_after_resolving() {
        let (server, harness) = default_server();
        let response = block_on(server.handle_token_request(&form("scope=read")));
        assert_error(
            &response,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "grant_type parameter required",
        );
        assert_eq!(harness.resolved.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn rejects_an_unsupported_grant_type_before_client_authentication() {
        let (server, _) = default_server();
        let request = finish(post("grant_type=password").header(AUTHORIZATION, "Basic bad"));
        let response = block_on(server.handle_token_request(&request));
        assert_error(
            &response,
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "invalid grant_type",
        );
    }

    #[test]
    fn answers_unsupported_grant_type_for_a_grant_type_that_does_not_parse() {
        let (server, _) = default_server();
        for grant_type in ["urn%3Aexample%3Aissue%0A", "caf%C3%A9", "%20", "a%20b"] {
            let response =
                block_on(server.handle_token_request(&form(&format!("grant_type={grant_type}"))));
            assert_error(
                &response,
                StatusCode::BAD_REQUEST,
                "unsupported_grant_type",
                "invalid grant_type",
            );
        }
    }

    #[test]
    fn refuses_repeated_parameters_before_resolving_in_a_fixed_order() {
        let (server, harness) = default_server();
        let cases = [
            (
                format!("grant_type={GRANT}&grant_type={GRANT}&client_id=a&client_id=b"),
                "client_id parameter must not be repeated",
            ),
            (
                format!("grant_type={GRANT}&grant_type=other"),
                "grant_type parameter must not be repeated",
            ),
            (
                format!("grant_type={GRANT}&scope=a&scope=b"),
                "scope parameter must not be repeated",
            ),
        ];
        for (body, description) in cases {
            let request = finish(post(&body).header(AUTHORIZATION, "Basic bad"));
            let response = block_on(server.handle_token_request(&request));
            assert_error(
                &response,
                StatusCode::BAD_REQUEST,
                "invalid_request",
                description,
            );
        }
        assert_eq!(harness.resolved.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn lets_an_unregistered_grant_type_repeat_another_grants_parameters() {
        let (server, _) = default_server();
        let response =
            block_on(server.handle_token_request(&form("grant_type=other&scope=a&scope=b")));
        assert_error(
            &response,
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "invalid grant_type",
        );
    }

    #[test]
    fn rejects_a_client_not_registered_for_the_grant() {
        let (server, _) = default_server();
        let mut request = form(&format!("grant_type={GRANT}"));
        request.headers_mut().insert(
            AUTHORIZATION,
            encode_basic_auth("no-grant", "secret").parse().unwrap(),
        );
        let response = block_on(server.handle_token_request(&request));
        assert_error(
            &response,
            StatusCode::BAD_REQUEST,
            "unauthorized_client",
            &format!("client is not authorized to use the {GRANT} grant type"),
        );
    }

    #[test]
    fn challenges_wrong_basic_credentials_with_the_realm() {
        let (server, _) = harness(vec![IssueGrant::new(GRANT)], |builder| {
            builder.realm("My \"realm\"")
        });
        let mut request = form(&format!("grant_type={GRANT}"));
        request.headers_mut().insert(
            AUTHORIZATION,
            encode_basic_auth("app", "wrong").parse().unwrap(),
        );
        let response = block_on(server.handle_token_request(&request));
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(json_body(&response)["error"], "invalid_client");
        assert_eq!(
            response.headers()[WWW_AUTHENTICATE],
            "Basic realm=\"My \\\"realm\\\"\""
        );
        assert_no_store(&response);
    }

    #[test]
    fn does_not_challenge_wrong_body_credentials() {
        let (server, _) = default_server();
        let mut request = form(&format!(
            "grant_type={GRANT}&client_id=app&client_secret=wrong"
        ));
        request.headers_mut().remove(AUTHORIZATION);
        let response = block_on(server.handle_token_request(&request));
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(response.headers().get(WWW_AUTHENTICATE).is_none());
        assert_no_store(&response);
    }

    #[test]
    fn rejects_a_public_client_presenting_a_secret() {
        let (server, _) = default_server();
        let mut request = form(&format!(
            "grant_type={GRANT}&client_id=public&client_secret=guess"
        ));
        request.headers_mut().remove(AUTHORIZATION);
        let response = block_on(server.handle_token_request(&request));
        assert_eq!(json_body(&response)["error"], "invalid_client");
    }

    #[test]
    fn passes_no_binding_without_dpop() {
        let grant = IssueGrant::new(GRANT);
        let seen = grant.seen_binding.clone();
        let (server, _) = harness(vec![grant], |builder| builder);
        let response = block_on(server.handle_token_request(&form(&format!("grant_type={GRANT}"))));
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(*seen.lock().unwrap(), Some(None));
    }

    #[test]
    fn refuses_a_client_that_requires_dpop_when_the_server_has_none() {
        let (server, harness) = default_server();
        let mut dpop = client("dpop", &[GRANT]);
        dpop.dpop = true;
        harness
            .context
            .clients
            .add(dpop, Some("secret"), None)
            .unwrap();
        let mut request = form(&format!("grant_type={GRANT}"));
        request.headers_mut().insert(
            AUTHORIZATION,
            encode_basic_auth("dpop", "secret").parse().unwrap(),
        );
        let response = block_on(server.try_handle_token_request(&request)).unwrap_err();
        assert_eq!(response.code(), ErrorCode::Server);
        assert_eq!(
            response.description(),
            Some("client requires DPoP but the server has no dpop option")
        );
    }

    #[test]
    fn revokes_a_token_bound_to_a_key_the_request_did_not_prove() {
        let mut grant = IssueGrant::new(GRANT);
        grant.confirmation = Some(TokenConfirmation {
            jkt: "thumbprint".to_owned(),
        });
        let (server, harness) = harness(vec![grant], |builder| builder);
        let error =
            block_on(server.try_handle_token_request(&form(&format!("grant_type={GRANT}"))))
                .unwrap_err();
        assert_eq!(error.code(), ErrorCode::Server);
        assert_eq!(
            error.description(),
            Some("token storage did not preserve the DPoP binding")
        );
        assert_eq!(error.headers()[CACHE_CONTROL], "no-store");
        assert!(
            block_on(harness.context.tokens.get_token("access-0"))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn writes_dpop_as_the_token_type_of_a_bound_token() {
        let (server, _) = default_server();
        let mut token = Token::<App>::new("bound", client("app", &[GRANT]));
        token.confirmation = Some(TokenConfirmation {
            jkt: "thumbprint".to_owned(),
        });
        let body = server.bearer_token(&IssuedToken::Access(token));
        assert_eq!(serde_json::to_value(&body).unwrap()["token_type"], "DPoP");
    }
}

mod revocation {
    use super::*;

    fn revoke(body: &str) -> Request {
        let mut request = form(body);
        *request.uri_mut() = format!("{ISSUER}/revoke").parse().unwrap();
        request
    }

    fn issue(server: &AuthorizationServer<App, Counting>, as_client: (&str, &str)) {
        let mut request = form(&format!("grant_type={GRANT}"));
        request.headers_mut().insert(
            AUTHORIZATION,
            encode_basic_auth(as_client.0, as_client.1).parse().unwrap(),
        );
        let response = block_on(server.handle_token_request(&request));
        assert_eq!(response.status(), StatusCode::OK);
    }

    fn refresh_server() -> (AuthorizationServer<App, Counting>, Harness) {
        let mut grant = IssueGrant::new(GRANT);
        grant.refresh = true;
        harness(vec![grant], |builder| builder)
    }

    #[test]
    fn revokes_the_clients_own_token_and_answers_200_with_no_body() {
        let (server, harness) = default_server();
        issue(&server, ("app", "secret"));
        let response = block_on(server.handle_revocation_request(&revoke("token=access-0")));
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.body().is_empty());
        assert!(
            block_on(harness.context.tokens.get_token("access-0"))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn answers_200_for_an_unknown_token() {
        let (server, _) = default_server();
        let response = block_on(server.handle_revocation_request(&revoke("token=unknown")));
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[test]
    fn leaves_another_clients_token_live() {
        let (server, harness) = default_server();
        issue(&server, ("other", "other-secret"));
        let response = block_on(server.handle_revocation_request(&revoke("token=access-0")));
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            block_on(harness.context.tokens.get_token("access-0"))
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn revokes_a_refresh_token_whatever_the_hint_says() {
        for hint in [
            "",
            "&token_type_hint=refresh_token",
            "&token_type_hint=access_token",
        ] {
            let (server, harness) = refresh_server();
            issue(&server, ("app", "secret"));
            let response = block_on(
                server.handle_revocation_request(&revoke(&format!("token=refresh-0{hint}"))),
            );
            assert_eq!(response.status(), StatusCode::OK);
            assert!(
                block_on(harness.context.tokens.get_refresh_token("refresh-0"))
                    .unwrap()
                    .is_none(),
                "{hint}"
            );
        }
    }

    #[test]
    fn requires_client_authentication() {
        let (server, harness) = default_server();
        let mut request = revoke("token=access-0");
        request.headers_mut().remove(AUTHORIZATION);
        let response = block_on(server.handle_revocation_request(&request));
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(json_body(&response)["error"], "invalid_client");
        assert_no_store(&response);
        assert_eq!(harness.resolved.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn requires_the_token_parameter_after_authenticating() {
        let (server, _) = default_server();
        let response =
            block_on(server.handle_revocation_request(&revoke("token_type_hint=access_token")));
        assert_error(
            &response,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "token parameter required",
        );
        let mut request = revoke("");
        request.headers_mut().remove(AUTHORIZATION);
        let response = block_on(server.handle_revocation_request(&request));
        assert_eq!(json_body(&response)["error"], "invalid_client");
    }

    #[test]
    fn refuses_malformed_requests() {
        let (server, harness) = default_server();
        let mut get = revoke("token=a");
        *get.method_mut() = Method::GET;
        assert_error(
            &block_on(server.handle_revocation_request(&get)),
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "method must be POST",
        );
        let mut json = revoke("token=a");
        json.headers_mut()
            .insert(CONTENT_TYPE, "application/json".parse().unwrap());
        assert_error(
            &block_on(server.handle_revocation_request(&json)),
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "content-type header must be application/x-www-form-urlencoded",
        );
        for name in ["token", "token_type_hint", "client_id", "client_secret"] {
            let response = block_on(
                server.handle_revocation_request(&revoke(&format!("token=a&{name}=b&{name}=c"))),
            );
            assert_error(
                &response,
                StatusCode::BAD_REQUEST,
                "invalid_request",
                &format!("{name} parameter must not be repeated"),
            );
        }
        assert_eq!(harness.resolved.load(Ordering::SeqCst), 0);
    }

    #[derive(Clone, Default)]
    struct Recorder {
        events: Arc<Mutex<Vec<(String, String, bool)>>>,
        fail: bool,
    }

    #[async_trait]
    impl OnRotatedOutRevocation<App, Context> for Recorder {
        async fn on_rotated_out_revocation(
            &self,
            event: &RotatedOutRevocation<App>,
            _context: &Context,
        ) -> Result<(), ServiceError> {
            self.events.lock().unwrap().push((
                event.family_id.clone(),
                event.client.id.clone(),
                event.family_revoked,
            ));
            if self.fail {
                Err(std::io::Error::other("hook failed").into())
            } else {
                Ok(())
            }
        }
    }

    fn rotated(recorder: Recorder) -> (AuthorizationServer<App, Counting>, Harness) {
        let mut grant = IssueGrant::new(GRANT);
        grant.refresh = true;
        let (server, harness) = harness(vec![grant], |builder| {
            builder.on_rotated_out_revocation(recorder)
        });
        issue(&server, ("app", "secret"));
        let store = &harness.context.tokens;
        let current = block_on(store.get_refresh_token("refresh-0"))
            .unwrap()
            .unwrap();
        let mut next_token = Token::new("access-next", client("app", &[GRANT]));
        next_token.user = Some(user());
        let mut next = RefreshToken::new(next_token, "refresh-next");
        next.family_id = current.family_id.clone();
        next.family_created_at = current.family_created_at;
        assert!(block_on(store.rotate(&current, next)).unwrap().is_some());
        (server, harness)
    }

    #[test]
    fn revokes_the_live_successor_of_a_rotated_out_token_and_reports_it_once() {
        for hint in [
            "",
            "&token_type_hint=refresh_token",
            "&token_type_hint=access_token",
        ] {
            let recorder = Recorder::default();
            let (server, harness) = rotated(recorder.clone());
            let response = block_on(
                server.handle_revocation_request(&revoke(&format!("token=refresh-0{hint}"))),
            );
            assert_eq!(response.status(), StatusCode::OK);
            assert!(
                block_on(harness.context.tokens.get_refresh_token("refresh-next"))
                    .unwrap()
                    .is_none(),
                "{hint}"
            );
            assert_eq!(
                *recorder.events.lock().unwrap(),
                [("family-0".to_owned(), "app".to_owned(), true)]
            );
        }
    }

    #[test]
    fn reports_family_revoked_false_when_no_live_member_was_left() {
        let recorder = Recorder::default();
        let (server, _) = rotated(recorder.clone());
        for _ in 0..2 {
            let response = block_on(server.handle_revocation_request(&revoke("token=refresh-0")));
            assert_eq!(response.status(), StatusCode::OK);
        }
        assert_eq!(
            *recorder.events.lock().unwrap(),
            [
                ("family-0".to_owned(), "app".to_owned(), true),
                ("family-0".to_owned(), "app".to_owned(), false),
            ]
        );
    }

    #[test]
    fn still_revokes_and_answers_200_when_the_hook_fails() {
        let recorder = Recorder {
            fail: true,
            ..Recorder::default()
        };
        let (server, harness) = rotated(recorder);
        let response = block_on(server.handle_revocation_request(&revoke("token=refresh-0")));
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            block_on(harness.context.tokens.get_refresh_token("refresh-next"))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn leaves_the_family_of_a_token_rotated_for_another_client_alone() {
        let recorder = Recorder::default();
        let (server, harness) = rotated(recorder.clone());
        let mut request = revoke("token=refresh-0");
        request.headers_mut().insert(
            AUTHORIZATION,
            encode_basic_auth("other", "other-secret").parse().unwrap(),
        );
        let response = block_on(server.handle_revocation_request(&request));
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            block_on(harness.context.tokens.get_refresh_token("refresh-next"))
                .unwrap()
                .is_some()
        );
        assert!(recorder.events.lock().unwrap().is_empty());
    }

    #[test]
    fn does_not_cascade_from_a_token_revoked_other_than_by_rotation() {
        let recorder = Recorder::default();
        let mut grant = IssueGrant::new(GRANT);
        grant.refresh = true;
        let (server, _) = harness(vec![grant], |builder| {
            builder.on_rotated_out_revocation(recorder.clone())
        });
        issue(&server, ("app", "secret"));
        for _ in 0..2 {
            let response = block_on(server.handle_revocation_request(&revoke("token=refresh-0")));
            assert_eq!(response.status(), StatusCode::OK);
        }
        assert!(recorder.events.lock().unwrap().is_empty());
    }
}

mod introspection {
    use super::*;

    fn introspect(body: &str) -> Request {
        let mut request = form(body);
        *request.uri_mut() = format!("{ISSUER}/introspect").parse().unwrap();
        request
    }

    fn save(harness: &Harness, token: Token<App>) {
        block_on(harness.context.tokens.save(token)).unwrap();
    }

    fn token(value: &str, owner: &str) -> Token<App> {
        let mut token = Token::new(value, client(owner, &[GRANT]));
        token.access_token_expires_at = Some(now() + Duration::from_millis(3_600_500));
        token.scope = Some("read write".parse().unwrap());
        token
    }

    fn answer(server: &AuthorizationServer<App, Counting>, body: &str) -> Value {
        let response = block_on(server.handle_introspection_request(&introspect(body)));
        assert_eq!(response.status(), StatusCode::OK);
        assert_no_store(&response);
        assert_eq!(
            response.headers()[CONTENT_TYPE],
            "application/json;charset=UTF-8"
        );
        json_body(&response)
    }

    #[test]
    fn describes_an_active_access_token_with_a_user() {
        let (server, harness) = default_server();
        let mut active = token("user-token", "other");
        active.user = Some(user());
        active.resource = Some("https://api.example.com/".to_owned());
        save(&harness, active);
        assert_eq!(
            answer(&server, "token=user-token"),
            json!({
                "active": true,
                "client_id": "other",
                "token_type": "Bearer",
                "aud": "https://api.example.com/",
                "scope": "read write",
                "exp": 1_700_003_600,
                "iss": ISSUER,
                "sub": "user-1",
                "username": "user-1",
            })
        );
    }

    #[test]
    fn states_the_users_id_as_sub() {
        let (server, harness) = default_server();
        let other = TestUser {
            id: "user-2".to_owned(),
        };
        harness.context.users.add(other.clone(), "pw").unwrap();
        let mut active = token("other-token", "app");
        active.user = Some(other);
        save(&harness, active);
        assert_eq!(answer(&server, "token=other-token")["sub"], "user-2");
    }

    #[test]
    fn identifies_a_machine_token_by_client_id_alone() {
        let (server, harness) = harness(vec![IssueGrant::new(GRANT)], |builder| {
            builder.introspection_claims(Claims)
        });
        save(&harness, token("machine-token", "app"));
        let body = answer(&server, "token=machine-token");
        assert_eq!(body["client_id"], "app");
        assert!(body.get("sub").is_none(), "{body}");
        assert!(body.get("username").is_none(), "{body}");
        assert_eq!(body["tenant"], "t1");
    }

    #[test]
    fn states_dpop_and_the_key_of_a_bound_token() {
        let (server, harness) = default_server();
        let mut bound = token("bound-token", "app");
        bound.confirmation = Some(TokenConfirmation {
            jkt: "thumbprint".to_owned(),
        });
        save(&harness, bound);
        let body = answer(&server, "token=bound-token");
        assert_eq!(body["token_type"], "DPoP");
        assert_eq!(body["cnf"], json!({ "jkt": "thumbprint" }));
    }

    #[test]
    fn describes_a_refresh_token_by_its_own_expiry_and_no_token_type() {
        let mut grant = IssueGrant::new(GRANT);
        grant.refresh = true;
        let (server, harness) = harness(vec![grant], |builder| builder);
        let mut refresh = RefreshToken::new(token("paired-access", "app"), "a-refresh");
        refresh.token.user = Some(user());
        refresh.refresh_token_expires_at = Some(now() + Duration::from_secs(86_400));
        block_on(harness.context.tokens.save_refresh_token(refresh)).unwrap();
        for hint in [
            "",
            "&token_type_hint=refresh_token",
            "&token_type_hint=access_token",
        ] {
            let body = answer(&server, &format!("token=a-refresh{hint}"));
            assert_eq!(body["active"], true, "{hint}");
            assert!(body.get("token_type").is_none(), "{body}");
            assert_eq!(body["exp"], 1_700_086_400, "{hint}");
        }
    }

    #[test]
    fn answers_inactive_for_an_unknown_token_or_one_at_its_expiry_instant() {
        let (server, harness) = default_server();
        assert_eq!(answer(&server, "token=unknown"), json!({ "active": false }));
        for (value, expires_at, active) in [
            ("at-expiry", now(), false),
            ("past-expiry", now() - Duration::from_secs(1), false),
            ("just-before", now() + Duration::from_millis(1), true),
        ] {
            let mut stored = token(value, "app");
            stored.access_token_expires_at = Some(expires_at);
            save(&harness, stored);
            let body = answer(&server, &format!("token={value}"));
            assert_eq!(body["active"], active, "{value}");
            if !active {
                assert_eq!(body, json!({ "active": false }));
            }
        }
        let mut forever = token("no-expiry", "app");
        forever.access_token_expires_at = None;
        save(&harness, forever);
        let body = answer(&server, "token=no-expiry");
        assert_eq!(body["active"], true);
        assert!(body.get("exp").is_none());
    }

    struct Claims;

    #[async_trait]
    impl udibo_oauth2::authorization::IntrospectionClaims<App, Context> for Claims {
        async fn introspection_claims(
            &self,
            _token: &Token<App>,
            _context: &Context,
        ) -> Result<serde_json::Map<String, Value>, ServiceError> {
            let claims = json!({
                "tenant": "t1",
                "scope": "admin",
                "client_id": "spoofed",
                "sub": "spoofed",
                "username": "spoofed",
                "act": { "sub": "spoofed", "client_id": "spoofed" },
                "cnf": { "jkt": "spoofed" },
                "exp": 1,
            });
            Ok(claims.as_object().unwrap().clone())
        }
    }

    struct FailingClaims;

    #[async_trait]
    impl udibo_oauth2::authorization::IntrospectionClaims<App, Context> for FailingClaims {
        async fn introspection_claims(
            &self,
            _token: &Token<App>,
            _context: &Context,
        ) -> Result<serde_json::Map<String, Value>, ServiceError> {
            Err(std::io::Error::other("claims-internal-marker").into())
        }
    }

    #[test]
    fn answers_a_failing_claims_hook_as_a_server_error_never_active() {
        let (server, harness) = harness(vec![IssueGrant::new(GRANT)], |builder| {
            builder.introspection_claims(FailingClaims)
        });
        let mut active = token("failing-claims", "app");
        active.user = Some(user());
        save(&harness, active);
        let response =
            block_on(server.handle_introspection_request(&introspect("token=failing-claims")));
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = json_body(&response);
        assert_eq!(body["error"], "server_error");
        assert!(body.get("active").is_none());
        assert!(!body.to_string().contains("claims-internal-marker"));
    }

    #[test]
    fn merges_introspection_claims_with_protocol_members_winning() {
        let (server, harness) = harness(vec![IssueGrant::new(GRANT)], |builder| {
            builder.introspection_claims(Claims)
        });
        let mut active = token("claims-token", "app");
        active.user = Some(user());
        save(&harness, active);
        let body = answer(&server, "token=claims-token");
        assert_eq!(body["tenant"], "t1");
        assert_eq!(body["scope"], "read write");
        assert_eq!(body["client_id"], "app");
        assert_eq!(body["sub"], "user-1");
        assert_eq!(body["exp"], 1_700_003_600);
        assert!(body.get("act").is_none(), "{body}");
        assert!(body.get("cnf").is_none(), "{body}");

        let mut forever = token("claims-forever", "app");
        forever.user = Some(user());
        forever.access_token_expires_at = None;
        save(&harness, forever);
        assert_eq!(answer(&server, "token=claims-forever")["exp"], 1);
    }

    #[test]
    fn applies_the_policy_to_resolved_unexpired_tokens() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorded = seen.clone();
        let (server, harness) = harness(vec![IssueGrant::new(GRANT)], move |builder| {
            builder
                .can_introspect(
                    move |client: &TestClient,
                          token: &Token<App>,
                          token_type: udibo_oauth2::services::TokenTypeHint| {
                        recorded
                            .lock()
                            .unwrap()
                            .push((token.client.id.clone(), token_type));
                        client.id == token.client.id
                    },
                )
                .introspection_claims(Claims)
        });
        save(&harness, token("own", "app"));
        save(&harness, token("foreign", "other"));
        assert_eq!(answer(&server, "token=own")["active"], true);
        assert_eq!(answer(&server, "token=foreign"), json!({ "active": false }));
        assert_eq!(answer(&server, "token=unknown"), json!({ "active": false }));
        assert_eq!(
            *seen.lock().unwrap(),
            [
                (
                    "app".to_owned(),
                    udibo_oauth2::services::TokenTypeHint::AccessToken
                ),
                (
                    "other".to_owned(),
                    udibo_oauth2::services::TokenTypeHint::AccessToken
                ),
            ]
        );
    }

    struct Unavailable;

    #[async_trait]
    impl udibo_oauth2::authorization::CanIntrospect<App, Context> for Unavailable {
        async fn can_introspect(
            &self,
            _client: &TestClient,
            _token: &Token<App>,
            _token_type: udibo_oauth2::services::TokenTypeHint,
            _context: &Context,
        ) -> Result<bool, ServiceError> {
            Err(std::io::Error::other("policy unavailable").into())
        }
    }

    #[test]
    fn fails_closed_when_the_policy_errors() {
        let (server, harness) = harness(vec![IssueGrant::new(GRANT)], |builder| {
            builder.can_introspect(Unavailable)
        });
        let mut active = token("policy-token", "app");
        active.user = Some(user());
        save(&harness, active);
        let response =
            block_on(server.handle_introspection_request(&introspect("token=policy-token")));
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = json_body(&response);
        assert_eq!(body["error"], "server_error");
        assert!(body.get("active").is_none());
        assert!(!body.to_string().contains("policy unavailable"));
        assert_no_store(&response);
    }

    #[test]
    fn refuses_malformed_or_unauthenticated_requests() {
        let (server, harness) = default_server();
        let mut get = introspect("token=a");
        *get.method_mut() = Method::GET;
        assert_error(
            &block_on(server.handle_introspection_request(&get)),
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "method must be POST",
        );
        for name in ["token", "token_type_hint", "client_id", "client_secret"] {
            assert_error(
                &block_on(server.handle_introspection_request(&introspect(&format!(
                    "token=a&{name}=b&{name}=c"
                )))),
                StatusCode::BAD_REQUEST,
                "invalid_request",
                &format!("{name} parameter must not be repeated"),
            );
        }
        assert_eq!(harness.resolved.load(Ordering::SeqCst), 0);
        let mut anonymous = introspect("token=a");
        anonymous.headers_mut().remove(AUTHORIZATION);
        let response = block_on(server.handle_introspection_request(&anonymous));
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(json_body(&response)["error"], "invalid_client");
        assert_error(
            &block_on(server.handle_introspection_request(&introspect("token_type_hint=x"))),
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "token parameter required",
        );
    }
}

mod metadata {
    use super::*;

    fn metadata_request() -> Request {
        http::Request::builder()
            .uri(format!("{ISSUER}/.well-known/oauth-authorization-server"))
            .body(Bytes::new())
            .unwrap()
    }

    fn document(server: &AuthorizationServer<App, Counting>) -> Value {
        let response = block_on(server.handle_metadata_request(&metadata_request()));
        assert_eq!(response.status(), StatusCode::OK);
        json_body(&response)
    }

    #[test]
    fn serves_the_document_with_no_store_unless_configured() {
        let (server, _) = default_server();
        let response = block_on(server.handle_metadata_request(&metadata_request()));
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
        assert_eq!(
            response.headers()[CONTENT_TYPE],
            "application/json;charset=UTF-8"
        );
        assert_eq!(
            json_body(&response),
            json!({
                "issuer": ISSUER,
                "authorization_endpoint": format!("{ISSUER}/authorize"),
                "token_endpoint": format!("{ISSUER}/token"),
                "revocation_endpoint": format!("{ISSUER}/revoke"),
                "introspection_endpoint": format!("{ISSUER}/introspect"),
                "grant_types_supported": [GRANT],
                "token_endpoint_auth_methods_supported": [
                    "client_secret_basic",
                    "client_secret_post",
                    "none",
                ],
                "response_types_supported": [],
            })
        );
        let (server, _) = harness(vec![], |builder| {
            builder.discovery_cache_control("public, max-age=60")
        });
        let response = block_on(server.handle_metadata_request(&metadata_request()));
        assert_eq!(response.headers()[CACHE_CONTROL], "public, max-age=60");
    }

    #[test]
    fn advertises_the_device_endpoint_only_with_a_configured_url() {
        let (server, _) = default_server();
        assert!(
            document(&server)
                .get("device_authorization_endpoint")
                .is_none()
        );

        let mut context = context_with(Some(ISSUER));
        context.endpoints.device_authorization =
            Some("https://device.example.com/start".to_owned());
        context.endpoints.token = Some("https://tokens.example.com/token".to_owned());
        let server = AuthorizationServer::<App, _>::builder(StaticResolver::new(context))
            .build()
            .unwrap();
        let response = block_on(server.handle_metadata_request(&metadata_request()));
        let body = json_body(&response);
        assert_eq!(
            body["device_authorization_endpoint"],
            "https://device.example.com/start"
        );
        assert_eq!(body["token_endpoint"], "https://tokens.example.com/token");
    }

    #[test]
    fn prefers_the_contexts_scopes_and_claims_including_an_empty_list() {
        let (server, _) = harness(vec![], |builder| {
            builder
                .scopes_supported(vec!["read".to_owned()])
                .claims_supported(vec!["sub".to_owned()])
        });
        let body = document(&server);
        assert_eq!(body["scopes_supported"], json!(["read"]));
        assert_eq!(body["claims_supported"], json!(["sub"]));

        let mut context = context_with(Some(ISSUER));
        context.scopes_supported = Some(vec![]);
        context.claims_supported = Some(vec!["email".to_owned()]);
        let server = AuthorizationServer::<App, _>::builder(StaticResolver::new(context))
            .scopes_supported(vec!["read".to_owned()])
            .claims_supported(vec!["sub".to_owned()])
            .build()
            .unwrap();
        let body = json_body(&block_on(
            server.handle_metadata_request(&metadata_request()),
        ));
        assert_eq!(body["scopes_supported"], json!([]));
        assert_eq!(body["claims_supported"], json!(["email"]));

        let (server, _) = default_server();
        let body = document(&server);
        assert!(body.get("scopes_supported").is_none());
        assert!(body.get("claims_supported").is_none());
    }

    #[test]
    fn treats_an_empty_issuer_as_none_and_leaves_out_an_empty_endpoint_url() {
        let server =
            AuthorizationServer::<App, _>::builder(StaticResolver::new(context_with(Some(""))))
                .build()
                .unwrap();
        let error = block_on(server.try_handle_metadata_request(&metadata_request())).unwrap_err();
        assert_eq!(error.code(), ErrorCode::Server);

        let mut context = context_with(Some(ISSUER));
        context.endpoints.token = Some(String::new());
        context.endpoints.device_authorization = Some(String::new());
        let server = AuthorizationServer::<App, _>::builder(StaticResolver::new(context))
            .build()
            .unwrap();
        let body = json_body(&block_on(
            server.handle_metadata_request(&metadata_request()),
        ));
        assert!(body.get("token_endpoint").is_none(), "{body}");
        assert!(
            body.get("device_authorization_endpoint").is_none(),
            "{body}"
        );
        assert_eq!(body["revocation_endpoint"], format!("{ISSUER}/revoke"));
    }

    #[test]
    fn refuses_to_serve_without_an_issuer() {
        let server =
            AuthorizationServer::<App, _>::builder(StaticResolver::new(context_with(None)))
                .build()
                .unwrap();
        let error = block_on(server.try_handle_metadata_request(&metadata_request())).unwrap_err();
        assert_eq!(error.code(), ErrorCode::Server);
        assert_eq!(
            error.description(),
            Some("issuer must be configured to serve authorization server metadata (RFC 8414)")
        );
        let response = block_on(server.handle_metadata_request(&metadata_request()));
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }
}
