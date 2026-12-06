#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "tests fail by panicking"
)]

use crate::error::ServiceError;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use bytes::Bytes;
use futures_executor::block_on;
use http::StatusCode;
use http::header::WWW_AUTHENTICATE;
use serde_json::json;

use super::*;
use crate::models::Client;
use crate::scope::Scope;
use crate::services::StaticResolver;

mod dpop;

#[derive(Clone, Debug, PartialEq, Eq)]
struct TestClient;

impl Client for TestClient {
    fn id(&self) -> &str {
        "client"
    }
}

#[derive(Clone, Debug)]
struct App;

impl OAuth2Types for App {
    type Client = TestClient;
    type User = String;
}

#[derive(Debug)]
struct At(SystemTime);

impl Clock for At {
    fn now(&self) -> SystemTime {
        self.0
    }
}

#[derive(Default)]
struct Tokens(HashMap<String, Token<App>>);

#[async_trait]
impl TokenReader<App> for Tokens {
    async fn get_token(&self, access_token: &str) -> Result<Option<Token<App>>, ServiceError> {
        Ok(self.0.get(access_token).cloned())
    }
}

struct Context(Tokens);

impl ResourceContext<App> for Context {
    type TokenReader = Tokens;

    fn token_reader(&self) -> &Tokens {
        &self.0
    }
}

type Server = ResourceServer<App, StaticResolver<Context>>;

fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000)
}

fn token(value: &str, scope: Option<&str>, expires_at: Option<SystemTime>) -> Token<App> {
    let mut token = Token::new(value, TestClient);
    token.user = Some("u1".to_owned());
    token.scope = scope.map(|scope| scope.parse().unwrap());
    token.access_token_expires_at = expires_at;
    token
}

fn server(tokens: Vec<Token<App>>) -> Server {
    let tokens = tokens
        .into_iter()
        .map(|token| (token.access_token.expose_secret().to_owned(), token))
        .collect();
    ResourceServer::new(StaticResolver::new(Context(Tokens(tokens))))
        .with_clock(Arc::new(At(now())))
}

fn get(authorization: Option<&str>) -> Request {
    let mut request = http::Request::get("https://api.test/profile");
    if let Some(value) = authorization {
        request = request.header(AUTHORIZATION, value);
    }
    request.body(Bytes::new()).unwrap()
}

fn post_form(body: &str, authorization: Option<&str>) -> Request {
    let mut request = http::Request::post("https://api.test/profile")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(value) = authorization {
        request = request.header(AUTHORIZATION, value);
    }
    request.body(Bytes::from(body.to_owned())).unwrap()
}

fn challenge(error: &OAuth2Error) -> Option<&str> {
    error
        .headers()
        .get(WWW_AUTHENTICATE)
        .and_then(|value| value.to_str().ok())
}

fn scope(value: &str) -> Scope {
    value.parse().unwrap()
}

#[test]
fn reads_a_bearer_token_in_any_case_with_surrounding_spaces() {
    for header in [
        "Bearer abc.def-ghi_jkl~m+n/o==",
        "bearer abc.def-ghi_jkl~m+n/o==",
        "BEARER abc.def-ghi_jkl~m+n/o==",
        "  Bearer   abc.def-ghi_jkl~m+n/o==  ",
    ] {
        assert_eq!(
            scheme_token(header, "bearer").as_deref(),
            Some("abc.def-ghi_jkl~m+n/o=="),
            "{header}"
        );
    }
}

#[test]
fn reads_no_bearer_token_from_another_scheme_or_a_malformed_value() {
    for header in [
        "Basic dXNlcjpwYXNz",
        "Bearer",
        "Bearer ",
        "Bearer a b",
        "Bearer ===",
        "Bearer a=b",
        "Bearerabc",
    ] {
        assert_eq!(scheme_token(header, "bearer"), None, "{header}");
    }
}

#[test]
fn builds_a_bare_challenge_without_an_error() {
    assert_eq!(
        server(vec![]).www_authenticate(None, None),
        "Bearer realm=\"Service\""
    );
}

#[test]
fn names_a_registered_error_code_its_description_and_the_scope() {
    let server = server(vec![]);
    let error = OAuth2Error::new(ErrorCode::InvalidToken, "token expired");
    assert_eq!(
        server.www_authenticate(Some(&error), None),
        "Bearer realm=\"Service\", error=\"invalid_token\", error_description=\"token expired\""
    );
    assert_eq!(
        server.www_authenticate(Some(&error), Some("read write")),
        "Bearer realm=\"Service\", error=\"invalid_token\", error_description=\"token expired\", scope=\"read write\""
    );
}

#[test]
fn omits_a_code_rfc_6750_does_not_register_but_keeps_the_scope() {
    let server = server(vec![]);
    for code in [ErrorCode::AccessDenied, ErrorCode::UnauthorizedClient] {
        let error = OAuth2Error::new(code, "refused");
        assert_eq!(
            server.www_authenticate(Some(&error), None),
            "Bearer realm=\"Service\""
        );
        assert_eq!(
            server.www_authenticate(Some(&error), Some("read")),
            "Bearer realm=\"Service\", scope=\"read\""
        );
    }
}

#[test]
fn escapes_a_quote_and_a_backslash_in_the_realm() {
    let server = server(vec![]).with_realm("a \"b\" \\c").unwrap();
    assert_eq!(
        server.www_authenticate(None, None),
        "Bearer realm=\"a \\\"b\\\" \\\\c\""
    );
}

#[test]
fn refuses_a_realm_outside_printable_ascii_and_keeps_the_default() {
    for realm in ["Café", "tab\there", "line\nbreak"] {
        assert!(server(vec![]).with_realm(realm).is_err(), "{realm}");
    }
    assert_eq!(server(vec![]).realm(), DEFAULT_REALM);
}

#[test]
fn limits_the_description_to_the_rfc_6750_character_set() {
    let server = server(vec![]);
    let error = OAuth2Error::new(ErrorCode::InvalidToken, "Caf\u{e9} \"q\" a\\b\u{7}\n🔑");
    assert_eq!(
        server.www_authenticate(Some(&error), None),
        "Bearer realm=\"Service\", error=\"invalid_token\", error_description=\"Caf? 'q' a?b?\""
    );
}

#[test]
fn collapses_spaces_in_the_scope_and_omits_a_scope_with_any_invalid_token() {
    let server = server(vec![]);
    assert_eq!(
        server.www_authenticate(None, Some("read  write")),
        "Bearer realm=\"Service\", scope=\"read write\""
    );
    for scope in [
        "files:wr\u{ef}te files:read",
        "read \"admin\"",
        "read a\\b",
        "  ",
    ] {
        assert_eq!(
            server.www_authenticate(None, Some(scope)),
            "Bearer realm=\"Service\"",
            "{scope}"
        );
    }
}

#[test]
fn every_challenge_is_a_valid_header_value() {
    let server = server(vec![]);
    for text in [
        "Łódź Projects",
        "Acme Portal™",
        "quote \" and backslash \\",
        "emoji 🔑 書く",
    ] {
        let error = OAuth2Error::new(ErrorCode::InsufficientScope, text);
        let challenge = server.www_authenticate(Some(&error), Some(&format!("read {text}")));
        assert!(
            challenge.bytes().all(|byte| (0x20..=0x7e).contains(&byte)),
            "{challenge}"
        );
        assert!(HeaderValue::from_str(&challenge).is_ok());
    }
}

#[test]
fn presents_the_header_token_before_the_form_token() {
    let server = server(vec![]);
    let presented = |request: &Request| {
        server
            .presented_token(request)
            .map(|token| token.access_token.expose_secret().to_owned())
    };
    assert_eq!(
        presented(&get(Some("Bearer header"))).as_deref(),
        Some("header")
    );
    assert_eq!(
        presented(&post_form("access_token=form&x=1", None)).as_deref(),
        Some("form")
    );
    assert_eq!(
        presented(&post_form("access_token=form", Some("Bearer header"))).as_deref(),
        Some("header")
    );
    assert_eq!(presented(&get(None)), None);
    assert_eq!(presented(&get(Some("Basic abc"))), None);
}

#[test]
fn reads_no_form_token_from_a_get_another_type_or_an_oversized_body() {
    let server = server(vec![]).with_max_token_body_bytes(20);
    let get_with_body = http::Request::get("https://api.test/")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Bytes::from_static(b"access_token=form"))
        .unwrap();
    let json_body = http::Request::post("https://api.test/")
        .header(CONTENT_TYPE, "application/json")
        .body(Bytes::from_static(b"access_token=form"))
        .unwrap();
    let oversized = post_form("access_token=form&padding=xxxxxxxx", None);
    for request in [get_with_body, json_body, oversized] {
        assert!(server.presented_token(&request).is_none());
    }
    assert!(
        server
            .presented_token(&post_form("access_token=form", None))
            .is_some()
    );
}

#[test]
fn reads_a_live_token_and_one_without_an_expiry() {
    let server = server(vec![
        token("live", None, Some(now() + Duration::from_secs(60))),
        token("forever", None, None),
    ]);
    let reader = &server.resolver().clone();
    let context = block_on(Resolver::<App>::resolve(reader, &get(None).into_parts().0)).unwrap();
    for value in ["live", "forever"] {
        let read = block_on(server.get_token(value, context.token_reader())).unwrap();
        assert_eq!(read.access_token.expose_secret(), value);
    }
}

#[test]
fn refuses_an_unknown_or_expired_token_as_invalid_token() {
    let server = server(vec![token(
        "expired",
        None,
        Some(now() - Duration::from_millis(1)),
    )]);
    let context = block_on(Resolver::<App>::resolve(
        server.resolver(),
        &get(None).into_parts().0,
    ))
    .unwrap();
    for (value, description) in [
        ("unknown", "invalid access token"),
        ("expired", "access token has expired"),
    ] {
        let error = block_on(server.get_token(value, context.token_reader())).unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidToken);
        assert_eq!(error.description(), Some(description));
    }
}

#[test]
fn applies_the_clock_skew_to_the_expiry() {
    let expired = token("t", None, Some(now() - Duration::from_secs(30)));
    let within = server(vec![expired.clone()]).with_clock_skew(Duration::from_secs(31));
    let at_deadline = server(vec![expired.clone()]).with_clock_skew(Duration::from_secs(30));
    let beyond = server(vec![expired]).with_clock_skew(Duration::from_secs(29));
    let read = |server: &Server| {
        let context = block_on(Resolver::<App>::resolve(
            server.resolver(),
            &get(None).into_parts().0,
        ))
        .unwrap();
        block_on(server.get_token("t", context.token_reader())).is_ok()
    };
    assert!(read(&within));
    assert!(!read(&at_deadline));
    assert!(!read(&beyond));
}

#[test]
fn authenticates_a_token_with_its_client_user_scope_and_claims() {
    let mut granted = token("t", Some("read write"), None);
    granted.claims = json!({ "roles": ["admin"] }).as_object().cloned();
    let server = server(vec![granted]);

    let authenticated =
        block_on(server.authenticate(&get(Some("Bearer t")), Some(&scope("read")))).unwrap();

    assert_eq!(authenticated.client(), &TestClient);
    assert_eq!(authenticated.user().map(String::as_str), Some("u1"));
    assert_eq!(authenticated.scope(), Some(&scope("read write")));
    assert!(authenticated.authorization.has_role("admin"));
    assert!(authenticated.actor().is_none());
}

#[test]
fn refuses_a_request_without_a_token_with_a_bare_challenge() {
    let error = block_on(server(vec![]).authenticate(&get(None), None)).unwrap_err();
    assert_eq!(error.code(), ErrorCode::AccessDenied);
    assert_eq!(error.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(challenge(&error), Some("Bearer realm=\"Service\""));
}

#[test]
fn challenges_an_invalid_token_with_its_code() {
    let error = block_on(server(vec![]).authenticate(&get(Some("Bearer nope")), None)).unwrap_err();
    assert_eq!(error.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        challenge(&error),
        Some(
            "Bearer realm=\"Service\", error=\"invalid_token\", error_description=\"invalid access token\""
        )
    );
}

#[test]
fn refuses_missing_scope_with_403_naming_the_required_scope() {
    let server = server(vec![
        token("narrow", Some("read"), None),
        token("none", None, None),
    ]);
    for value in ["narrow", "none"] {
        let error = block_on(server.authenticate(
            &get(Some(&format!("Bearer {value}"))),
            Some(&scope("read write")),
        ))
        .unwrap_err();
        assert_eq!(error.code(), ErrorCode::InsufficientScope);
        assert_eq!(error.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            challenge(&error),
            Some(
                "Bearer realm=\"Service\", error=\"insufficient_scope\", error_description=\"insufficient scope\", scope=\"read write\""
            ),
            "{value}"
        );
    }
}

fn hierarchy(granted: &Scope, required: &Scope) -> bool {
    required.tokens().all(|token| {
        granted.contains(token)
            || token
                .split_once(':')
                .is_some_and(|(parent, _)| granted.contains(parent))
    })
}

fn hierarchy_server() -> Server {
    let mut viewer = token("parent", Some("repo"), None);
    viewer.claims = json!({ "roles": ["viewer"] }).as_object().cloned();
    server(vec![
        viewer,
        token("none", None, None),
        token("empty", Some(""), None),
    ])
    .with_scope_predicate(hierarchy)
}

fn authenticated(server: &Server, value: &str) -> Authenticated<App> {
    block_on(server.authenticate(&get(Some(&format!("Bearer {value}"))), None)).unwrap()
}

#[test]
fn honors_a_scope_hierarchy_through_the_predicate_but_never_for_a_scopeless_token() {
    let server = hierarchy_server();
    let accepted =
        block_on(server.authenticate(&get(Some("Bearer parent")), Some(&scope("repo:read"))));
    assert!(accepted.is_ok(), "{accepted:?}");
    let refused = block_on(server.authenticate(&get(Some("Bearer parent")), Some(&scope("admin"))))
        .unwrap_err();
    assert_eq!(refused.code(), ErrorCode::InsufficientScope);
    for value in ["none", "empty"] {
        let error = block_on(server.authenticate(
            &get(Some(&format!("Bearer {value}"))),
            Some(&scope("repo:read")),
        ))
        .unwrap_err();
        assert_eq!(error.code(), ErrorCode::InsufficientScope, "{value}");
    }
}

#[test]
fn never_asks_the_predicate_about_an_empty_or_absent_grant_and_lets_an_empty_requirement_pass() {
    let server = server(vec![
        token("scoped", Some("read"), None),
        token("none", None, None),
        token("empty", Some(""), None),
    ])
    .with_scope_predicate(|_, _| true);
    for value in ["none", "empty"] {
        assert!(!server.scope_satisfies(authenticated(&server, value).scope(), &scope("read")));
    }
    for value in ["scoped", "none", "empty"] {
        assert!(
            server.scope_satisfies(authenticated(&server, value).scope(), &Scope::empty()),
            "{value}"
        );
    }
    let plain = self::server(vec![token("none", None, None)]);
    assert!(plain.scope_satisfies(None, &Scope::empty()));
    assert!(!plain.scope_satisfies(Some(&Scope::empty()), &scope("read")));
}

/// Each case of `spec/scope.yaml` as `key: value` pairs, quotes dropped. The
/// file is flat YAML written by hand, so a line reader is enough.
fn scope_spec_cases() -> Vec<HashMap<String, String>> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../spec/scope.yaml");
    let text = std::fs::read_to_string(path).unwrap();
    let cases = text.split("\ncases:").nth(1).unwrap();
    cases
        .split("\n  - ")
        .skip(1)
        .map(|block| {
            block
                .lines()
                .filter_map(|line| line.trim().split_once(": "))
                .map(|(key, value)| (key.to_owned(), value.trim_matches('"').to_owned()))
                .collect()
        })
        .collect()
}

#[test]
fn scope_satisfaction_follows_every_spec_case() {
    let cases = scope_spec_cases();
    assert!(cases.len() >= 12);
    for case in &cases {
        let plain = server(Vec::new());
        let checked = match case["predicate"].as_str() {
            "containment" => plain,
            "always" => plain.with_scope_predicate(|_, _| true),
            other => panic!("unknown predicate {other}"),
        };
        let granted = case
            .get("granted")
            .map(|text| text.parse::<Scope>().unwrap());
        let required: Scope = case["required"].parse().unwrap();
        let expected: bool = case["satisfied"].parse().unwrap();
        assert_eq!(
            checked.scope_satisfies(granted.as_ref(), &required),
            expected,
            "{case:?}"
        );
    }
}

#[test]
fn server_has_scope_applies_the_predicate_where_authorization_has_scope_does_not() {
    let server = hierarchy_server();
    let parent = authenticated(&server, "parent");
    assert!(server.has_scope(&parent, &scope("repo:read")));
    assert!(!parent.authorization.has_scope("repo:read"));
    assert!(!server.has_scope(&parent, &scope("admin")));
}

#[test]
fn assert_authorized_uses_the_predicate_and_unmet_does_not_recheck_scope() {
    let server = hierarchy_server();
    let parent = authenticated(&server, "parent");
    let mut conditions = RequireConditions {
        scope: Some(scope("repo:read")),
        role: vec!["viewer".to_owned()],
        ..RequireConditions::default()
    };
    assert!(server.assert_authorized(&parent, &conditions).is_ok());
    conditions.scope = Some(scope("admin"));
    let error = server.assert_authorized(&parent, &conditions).unwrap_err();
    assert_eq!(error.code(), ErrorCode::InsufficientScope);
}

#[test]
fn a_predicate_refusal_challenges_for_the_required_scope_in_both_error_formats() {
    for format in [ErrorFormat::OAuth2, ErrorFormat::ProblemDetails] {
        let server = hierarchy_server().with_error_format(format);
        let error = block_on(
            server.authenticate(&get(Some("Bearer parent")), Some(&scope("admin repo:read"))),
        )
        .unwrap_err();
        let response = server.error_response(&error);
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{format:?}");
        let header = response
            .headers()
            .get(WWW_AUTHENTICATE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        assert!(
            header.contains("error=\"insufficient_scope\"")
                && header.contains("scope=\"admin repo:read\""),
            "{format:?}: {header}"
        );
    }
}

#[test]
fn checks_scope_then_the_first_unmet_condition() {
    let mut granted = token("t", Some("read"), None);
    granted.claims = json!({ "roles": ["viewer"] }).as_object().cloned();
    let server = server(vec![granted]);
    let authenticated = block_on(server.authenticate(&get(Some("Bearer t")), None)).unwrap();

    let mut conditions = RequireConditions {
        scope: Some(scope("read")),
        role: vec!["viewer".to_owned()],
        ..RequireConditions::default()
    };
    assert!(
        server
            .assert_authorized(&authenticated, &conditions)
            .is_ok()
    );

    conditions.scope = Some(scope("write"));
    let error = server
        .assert_authorized(&authenticated, &conditions)
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::InsufficientScope);

    conditions.scope = None;
    conditions.role = vec!["admin".to_owned()];
    let error = server
        .assert_authorized(&authenticated, &conditions)
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::InsufficientPermissions);
    assert_eq!(error.description(), Some("requires role: admin"));
    assert_eq!(challenge(&error), Some("Bearer realm=\"Service\""));
}

#[test]
fn names_each_unmet_condition() {
    let cases = [
        (
            AuthorizationFailure::Organization(OrganizationRequirement::Any),
            "requires organization: an active organization",
        ),
        (
            AuthorizationFailure::Organization(OrganizationRequirement::Is(OrganizationMatch::Id(
                "org_1".to_owned(),
            ))),
            "requires organization: org_1",
        ),
        (
            AuthorizationFailure::Organization(OrganizationRequirement::Is(
                OrganizationMatch::Slug("acme".to_owned()),
            )),
            "requires organization: slug acme",
        ),
        (
            AuthorizationFailure::OrgRole("owner".to_owned()),
            "requires organization role: owner",
        ),
        (
            AuthorizationFailure::Permission("files:write".to_owned()),
            "requires permission: files:write",
        ),
    ];
    for (failure, message) in cases {
        assert_eq!(failure_message(&failure), message);
    }
}

const STORE_MARKER: &str = "db-host-7 password=hunter2";

struct FailingReader {
    upstream: bool,
}

#[async_trait]
impl TokenReader<App> for FailingReader {
    async fn get_token(&self, _access_token: &str) -> Result<Option<Token<App>>, ServiceError> {
        if self.upstream {
            return Err(OAuth2Error::new(ErrorCode::InvalidClient, STORE_MARKER)
                .with_header(
                    WWW_AUTHENTICATE,
                    HeaderValue::from_static("Basic realm=\"hunter2\""),
                )
                .into_upstream()
                .into());
        }
        Err(std::io::Error::other(STORE_MARKER).into())
    }
}

struct FailingContext(FailingReader);

impl ResourceContext<App> for FailingContext {
    type TokenReader = FailingReader;

    fn token_reader(&self) -> &FailingReader {
        &self.0
    }
}

fn response_text(response: &Response) -> String {
    let mut text = format!("{}\n", response.status());
    for (name, value) in response.headers() {
        text.push_str(&format!(
            "{name}: {}\n",
            String::from_utf8_lossy(value.as_bytes())
        ));
    }
    text.push_str(&String::from_utf8_lossy(response.body()));
    text
}

#[test]
fn keeps_a_failing_readers_error_text_out_of_both_error_formats() {
    let cases = [ErrorFormat::OAuth2, ErrorFormat::ProblemDetails]
        .into_iter()
        .flat_map(|format| [(format, false), (format, true)]);
    for (format, upstream) in cases {
        let server =
            ResourceServer::<App, _>::new(StaticResolver::new(FailingContext(FailingReader {
                upstream,
            })))
            .with_clock(Arc::new(At(now())))
            .with_error_format(format);
        let error = block_on(server.authenticate(&get(Some("Bearer abc")), None)).unwrap_err();
        assert_eq!(error.code(), ErrorCode::Server);
        let source = std::error::Error::source(&error).unwrap().to_string();
        assert!(source.contains(STORE_MARKER), "{source}");
        let response = server.error_response(&error);
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let text = response_text(&response);
        assert!(!text.contains("hunter2"), "{format:?}: {text}");
        assert!(!text.contains("db-host-7"), "{format:?}: {text}");
        let challenge = server.www_authenticate(Some(&error), Some("read"));
        assert!(!challenge.contains("hunter2"), "{challenge}");
    }
}

struct BrokenResolver;

#[async_trait]
impl Resolver<App> for BrokenResolver {
    type Context = FailingContext;

    async fn resolve(
        &self,
        _request: &http::request::Parts,
    ) -> Result<FailingContext, ServiceError> {
        Err(std::io::Error::other("tenant-lookup-hunter2").into())
    }
}

#[test]
fn answers_a_failing_resolver_as_a_hidden_server_error_in_both_error_formats() {
    for format in [ErrorFormat::OAuth2, ErrorFormat::ProblemDetails] {
        let server = ResourceServer::<App, _>::new(BrokenResolver)
            .with_clock(Arc::new(At(now())))
            .with_error_format(format);
        let error = block_on(server.authenticate(&get(Some("Bearer abc")), None)).unwrap_err();
        assert_eq!(error.code(), ErrorCode::Server);
        let response = server.error_response(&error);
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let text = response_text(&response);
        assert!(!text.contains("hunter2"), "{format:?}: {text}");
        let challenge = server.www_authenticate(Some(&error), Some("read"));
        assert!(!challenge.contains("hunter2"), "{challenge}");
    }
}

struct UnknownTenant;

#[async_trait]
impl Resolver<App> for UnknownTenant {
    type Context = FailingContext;

    async fn resolve(
        &self,
        _request: &http::request::Parts,
    ) -> Result<FailingContext, ServiceError> {
        Err(
            OAuth2Error::new(ErrorCode::InvalidRequest, "unknown tenant")
                .with_status(StatusCode::NOT_FOUND)
                .into(),
        )
    }
}

#[test]
fn answers_a_resolvers_deliberate_oauth_error_as_itself() {
    let server = ResourceServer::<App, _>::new(UnknownTenant).with_clock(Arc::new(At(now())));
    let error = block_on(server.authenticate(&get(Some("Bearer abc")), None)).unwrap_err();
    assert_eq!(
        (error.code(), error.status(), error.description()),
        (
            ErrorCode::InvalidRequest,
            StatusCode::NOT_FOUND,
            Some("unknown tenant")
        )
    );
}
