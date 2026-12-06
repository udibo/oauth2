//! The client credentials grant and the shared token-issuing steps, through
//! the authorization server's token endpoint over the in-memory stores.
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
use http::header::{AUTHORIZATION, CONTENT_TYPE, WWW_AUTHENTICATE};
use http::{Method, StatusCode};
use serde_json::Value;
use udibo_oauth2::authorization::grants::{
    ClientCredentialsGrant, GenerateTokenRequest, accept_scope, generate_token, parse_scope,
};
use udibo_oauth2::authorization::{
    AuthenticatedClient, AuthorizationServer, ClientAuthMethod, Form, Grant, IssuedToken,
    TokenBinding, TokenRequest,
};
use udibo_oauth2::basic_auth::encode_basic_auth;
use udibo_oauth2::clock::Clock;
use udibo_oauth2::error::{ErrorCode, ServiceError};
use udibo_oauth2::models::GrantType;
use udibo_oauth2::models::{ActorClaim, AuthenticationContext, Client, TokenConfirmation, User};
use udibo_oauth2::scope::Scope;
use udibo_oauth2::secret::SecretString;
use udibo_oauth2::services::{
    AccessTokenExtensions, AccessTokenRequest, DefaultTokenPolicy, OpaqueTokenGenerator,
    RefreshTokenRequest, Resolver, ResourcePolicy, ResourcePolicyContext, ScopeDecision,
    StaticResolver, TokenGenerator, TokenPolicy, TokenReader, async_trait,
};
use udibo_oauth2::{OAuth2Types, Request, Response};
use udibo_oauth2_testing::MemoryContext;

const ISSUER: &str = "https://auth.example.com";
const RESOURCE: &str = "https://api.example.com/workspaces/one";
const OTHER: &str = "https://api.example.com/workspaces/two";

#[derive(Clone, Debug)]
struct TestClient {
    id: String,
    grants: Vec<GrantType>,
}

impl Client for TestClient {
    fn id(&self) -> &str {
        &self.id
    }

    fn grants(&self) -> &[GrantType] {
        &self.grants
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

    fn username(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed(&self.id))
    }
}

#[derive(Clone, Debug)]
struct App;

impl OAuth2Types for App {
    type Client = TestClient;
    type User = TestUser;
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

fn client(id: &str) -> TestClient {
    TestClient {
        id: id.to_owned(),
        grants: vec![GrantType::ClientCredentials],
    }
}

fn user(id: &str) -> TestUser {
    TestUser { id: id.to_owned() }
}

fn scope(text: &str) -> Scope {
    text.parse().unwrap()
}

/// What the generator was asked to mint.
#[derive(Clone, Debug, PartialEq)]
struct Minted {
    user: Option<String>,
    scope: Option<String>,
    expires_at: Option<SystemTime>,
    resource: Option<String>,
    authentication_context: Option<AuthenticationContext>,
    extensions: AccessTokenExtensions,
}

#[derive(Default)]
struct Recording {
    minted: Mutex<Vec<Minted>>,
    refresh_minted: Mutex<usize>,
}

#[async_trait]
impl TokenGenerator<App> for Recording {
    async fn generate_access_token(
        &self,
        request: &AccessTokenRequest<'_, App>,
    ) -> Result<SecretString, ServiceError> {
        self.minted.lock().unwrap().push(Minted {
            user: request.user.map(|user| user.id.clone()),
            scope: request.scope.map(ToString::to_string),
            expires_at: request.expires_at,
            resource: request.resource.map(str::to_owned),
            authentication_context: request.authentication_context.cloned(),
            extensions: request.extensions.clone(),
        });
        <OpaqueTokenGenerator as TokenGenerator<App>>::generate_access_token(
            &OpaqueTokenGenerator,
            request,
        )
        .await
    }

    async fn generate_refresh_token(
        &self,
        request: &RefreshTokenRequest<'_, App>,
    ) -> Result<SecretString, ServiceError> {
        *self.refresh_minted.lock().unwrap() += 1;
        <OpaqueTokenGenerator as TokenGenerator<App>>::generate_refresh_token(
            &OpaqueTokenGenerator,
            request,
        )
        .await
    }
}

/// The default policy with a fixed scope decision and optional family cap.
struct Deciding {
    decision: ScopeDecision<Scope>,
    family: Option<Duration>,
    unexpiring: bool,
    asked: Mutex<Vec<Option<String>>>,
}

impl Deciding {
    fn new(decision: ScopeDecision<Scope>) -> Self {
        Self {
            decision,
            family: None,
            unexpiring: false,
            asked: Mutex::new(Vec::new()),
        }
    }

    fn inner() -> DefaultTokenPolicy {
        DefaultTokenPolicy::new().with_clock(Arc::new(At(now())))
    }
}

#[async_trait]
impl TokenPolicy<App> for Deciding {
    async fn accepted_scope(
        &self,
        _client: &TestClient,
        user: Option<&TestUser>,
        _scope: Option<&Scope>,
    ) -> Result<ScopeDecision<Scope>, ServiceError> {
        self.asked
            .lock()
            .unwrap()
            .push(user.map(|user| user.id.clone()));
        Ok(self.decision.clone())
    }

    async fn access_token_expires_at(
        &self,
        client: &TestClient,
        user: Option<&TestUser>,
        scope: Option<&Scope>,
    ) -> Result<Option<SystemTime>, ServiceError> {
        if self.unexpiring {
            return Ok(None);
        }
        <DefaultTokenPolicy as TokenPolicy<App>>::access_token_expires_at(
            &Self::inner(),
            client,
            user,
            scope,
        )
        .await
    }

    async fn refresh_token_expires_at(
        &self,
        client: &TestClient,
        user: &TestUser,
        scope: Option<&Scope>,
    ) -> Result<Option<SystemTime>, ServiceError> {
        if self.unexpiring {
            return Ok(None);
        }
        <DefaultTokenPolicy as TokenPolicy<App>>::refresh_token_expires_at(
            &Self::inner(),
            client,
            user,
            scope,
        )
        .await
    }

    async fn refresh_token_family_expires_at(
        &self,
        _client: &TestClient,
        _user: Option<&TestUser>,
        family_created_at: SystemTime,
        _scope: Option<&Scope>,
    ) -> Result<Option<SystemTime>, ServiceError> {
        Ok(self.family.map(|family| family_created_at + family))
    }
}

/// What the resource policy was asked.
#[derive(Clone, Debug, PartialEq)]
struct Judged {
    user: Option<String>,
    resource: Option<String>,
    scope: Option<String>,
    grant_type: String,
}

struct Targets {
    accept: Vec<Option<&'static str>>,
    fail: bool,
    judged: Arc<Mutex<Vec<Judged>>>,
}

#[async_trait]
impl ResourcePolicy<App> for Targets {
    async fn accepted_resource(
        &self,
        _client: &TestClient,
        user: Option<&TestUser>,
        resource: Option<&str>,
        scope: Option<&Scope>,
        context: &ResourcePolicyContext,
    ) -> Result<bool, ServiceError> {
        self.judged.lock().unwrap().push(Judged {
            user: user.map(|user| user.id.clone()),
            resource: resource.map(str::to_owned),
            scope: scope.map(ToString::to_string),
            grant_type: context.grant_type.to_string(),
        });
        if self.fail {
            return Err(std::io::Error::other("policy failed").into());
        }
        Ok(self.accept.contains(&resource))
    }
}

fn targets(accept: &[Option<&'static str>]) -> (Targets, Arc<Mutex<Vec<Judged>>>) {
    let judged = Arc::new(Mutex::new(Vec::new()));
    (
        Targets {
            accept: accept.to_vec(),
            fail: false,
            judged: judged.clone(),
        },
        judged,
    )
}

struct Fixture {
    server: AuthorizationServer<App, StaticResolver<MemoryContext<App>>>,
    context: Context,
    generator: Arc<Recording>,
}

fn fixture_with(
    grant: ClientCredentialsGrant<App>,
    policy: Option<Arc<dyn TokenPolicy<App>>>,
) -> Fixture {
    let mut context = MemoryContext::<App>::with_clock(Some(ISSUER), Arc::new(At(now())));
    let generator = Arc::new(Recording::default());
    context.generator = generator.clone();
    if let Some(policy) = policy {
        context.policy = policy;
    }
    context
        .clients
        .add(client("machine"), Some("machine-secret"), None)
        .unwrap();
    context
        .clients
        .add(client("bot"), Some("bot-secret"), Some("bot-account"))
        .unwrap();
    context.clients.add(client("public"), None, None).unwrap();
    context.users.add(user("bot-account"), "password").unwrap();
    let resolver = StaticResolver::new(context);
    let context = block_on(
        <StaticResolver<MemoryContext<App>> as Resolver<App>>::resolve(
            &resolver,
            &http::Request::new(()).into_parts().0,
        ),
    )
    .unwrap();
    let server = AuthorizationServer::builder(resolver)
        .clock(Arc::new(At(now())))
        .client_credentials(grant)
        .build()
        .unwrap();
    Fixture {
        server,
        context,
        generator,
    }
}

fn fixture() -> Fixture {
    fixture_with(ClientCredentialsGrant::new(), None)
}

fn request(body: &str, authorization: Option<(&str, &str)>) -> Request {
    let mut builder = http::Request::builder()
        .method(Method::POST)
        .uri(format!("{ISSUER}/token"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some((id, secret)) = authorization {
        builder = builder.header(AUTHORIZATION, encode_basic_auth(id, secret));
    }
    builder.body(Bytes::from(body.to_owned())).unwrap()
}

fn machine(body: &str) -> Request {
    request(
        &format!("grant_type=client_credentials{body}"),
        Some(("machine", "machine-secret")),
    )
}

fn send(fixture: &Fixture, request: Request) -> (Response, Value) {
    let response = block_on(fixture.server.handle_token_request(&request));
    let body = serde_json::from_slice(response.body()).unwrap();
    (response, body)
}

fn assert_error(response: &Response, body: &Value, status: StatusCode, error: &str) {
    assert_eq!(response.status(), status, "{body}");
    assert_eq!(body["error"], error, "{body}");
    assert!(body.get("access_token").is_none(), "{body}");
}

fn stored(fixture: &Fixture, body: &Value) -> udibo_oauth2::models::Token<App> {
    block_on(
        fixture
            .context
            .tokens
            .get_token(body["access_token"].as_str().unwrap()),
    )
    .unwrap()
    .unwrap()
}

mod issuance {
    use super::*;

    #[test]
    fn issues_an_access_token_and_no_refresh_token_to_a_machine_client() {
        let fixture = fixture();
        let (response, body) = send(&fixture, machine(""));
        assert_eq!(response.status(), StatusCode::OK, "{body}");
        assert_eq!(body["token_type"], "Bearer");
        assert_eq!(body["expires_in"], 3600);
        assert!(body.get("refresh_token").is_none());
        assert!(body.get("scope").is_none());
        let token = stored(&fixture, &body);
        assert_eq!(token.client.id, "machine");
        assert!(token.user.is_none());
        assert!(token.scope.is_none());
        assert_eq!(
            token.access_token_expires_at,
            Some(now() + Duration::from_secs(3600))
        );
        assert_eq!(*fixture.generator.refresh_minted.lock().unwrap(), 0);
    }

    #[test]
    fn issues_the_requested_scope() {
        let fixture = fixture();
        let (response, body) = send(&fixture, machine("&scope=read%20write"));
        assert_eq!(response.status(), StatusCode::OK, "{body}");
        assert_eq!(body["scope"], "read write");
        assert_eq!(stored(&fixture, &body).scope, Some(scope("read write")));
    }

    #[test]
    fn treats_an_empty_scope_as_none_requested() {
        let fixture = fixture();
        let (response, body) = send(&fixture, machine("&scope="));
        assert_eq!(response.status(), StatusCode::OK, "{body}");
        assert!(stored(&fixture, &body).scope.is_none());
    }

    #[test]
    fn issues_the_user_the_client_resolves_without_a_refresh_token() {
        let fixture = fixture();
        let (response, body) = send(
            &fixture,
            request(
                "grant_type=client_credentials&scope=read",
                Some(("bot", "bot-secret")),
            ),
        );
        assert_eq!(response.status(), StatusCode::OK, "{body}");
        assert!(body.get("refresh_token").is_none());
        let token = stored(&fixture, &body);
        assert_eq!(token.user.unwrap().id, "bot-account");
        assert_eq!(*fixture.generator.refresh_minted.lock().unwrap(), 0);
    }

    #[test]
    fn hands_the_generator_the_token_it_is_minting() {
        let fixture = fixture();
        let (response, body) = send(&fixture, machine("&scope=read"));
        assert_eq!(response.status(), StatusCode::OK, "{body}");
        assert_eq!(
            *fixture.generator.minted.lock().unwrap(),
            vec![Minted {
                user: None,
                scope: Some("read".to_owned()),
                expires_at: Some(now() + Duration::from_secs(3600)),
                resource: None,
                authentication_context: None,
                extensions: AccessTokenExtensions::default(),
            }]
        );
    }

    #[test]
    fn revokes_a_token_issued_with_no_user() {
        let fixture = fixture();
        let (_, body) = send(&fixture, machine(""));
        let access_token = body["access_token"].as_str().unwrap();
        let response = block_on(fixture.server.handle_revocation_request(&request(
            &format!("token={access_token}"),
            Some(("machine", "machine-secret")),
        )));
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            block_on(fixture.context.tokens.get_token(access_token))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn binds_the_token_to_the_dpop_key_the_server_verified() {
        let fixture = fixture();
        let request = machine("");
        let form = Form::parse(request.body());
        let binding = TokenBinding::new(TokenConfirmation {
            jkt: "verified-key".to_owned(),
        });
        let issued = block_on(Grant::<App, Context>::token(
            &ClientCredentialsGrant::new(),
            &TokenRequest::new(&request, &form),
            &fixture.context,
            &AuthenticatedClient::new(client("machine"), ClientAuthMethod::ClientSecretBasic),
            Some(&binding),
        ))
        .unwrap();
        assert_eq!(
            issued.token().confirmation.as_ref().unwrap().jkt,
            "verified-key"
        );
        let saved = block_on(
            fixture
                .context
                .tokens
                .get_token(issued.token().access_token.expose_secret()),
        )
        .unwrap()
        .unwrap();
        assert_eq!(saved.confirmation, issued.token().confirmation);
        assert_eq!(
            fixture.generator.minted.lock().unwrap()[0]
                .extensions
                .confirmation
                .as_ref()
                .unwrap()
                .jkt,
            "verified-key"
        );
    }

    #[test]
    fn refuses_a_repeated_scope() {
        let fixture = fixture();
        let (response, body) = send(&fixture, machine("&scope=read&scope=write"));
        assert_error(&response, &body, StatusCode::BAD_REQUEST, "invalid_request");
        assert_eq!(
            body["error_description"],
            "scope parameter must not be repeated"
        );
    }

    #[test]
    fn refuses_a_malformed_scope() {
        let fixture = fixture();
        let (response, body) = send(&fixture, machine("&scope=read%20%20write"));
        assert_error(&response, &body, StatusCode::BAD_REQUEST, "invalid_scope");
        assert!(fixture.generator.minted.lock().unwrap().is_empty());
    }
}

mod scope_policy {
    use super::*;

    #[test]
    fn issues_the_scope_a_grant_decision_names() {
        let policy = Arc::new(Deciding::new(ScopeDecision::Grant(scope("read"))));
        let fixture = fixture_with(ClientCredentialsGrant::new(), Some(policy.clone()));
        let (response, body) = send(&fixture, machine("&scope=read%20write"));
        assert_eq!(response.status(), StatusCode::OK, "{body}");
        assert_eq!(body["scope"], "read");
        assert_eq!(stored(&fixture, &body).scope, Some(scope("read")));
    }

    #[test]
    fn asks_the_policy_about_the_user_the_client_resolves() {
        let policy = Arc::new(Deciding::new(ScopeDecision::Accept));
        let fixture = fixture_with(ClientCredentialsGrant::new(), Some(policy.clone()));
        send(&fixture, machine(""));
        send(
            &fixture,
            request("grant_type=client_credentials", Some(("bot", "bot-secret"))),
        );
        assert_eq!(
            *policy.asked.lock().unwrap(),
            vec![None, Some("bot-account".to_owned())]
        );
    }

    #[test]
    fn refuses_a_rejected_scope_before_generating() {
        let policy = Arc::new(Deciding::new(ScopeDecision::Reject));
        let fixture = fixture_with(ClientCredentialsGrant::new(), Some(policy));
        let (response, body) = send(&fixture, machine("&scope=admin"));
        assert_error(&response, &body, StatusCode::BAD_REQUEST, "invalid_scope");
        assert_eq!(body["error_description"], "invalid scope");
        let (response, body) = send(&fixture, machine(""));
        assert_error(&response, &body, StatusCode::BAD_REQUEST, "invalid_scope");
        assert_eq!(body["error_description"], "scope required");
        assert!(fixture.generator.minted.lock().unwrap().is_empty());
    }
}

mod client_authentication {
    use super::*;

    fn assert_invalid_client(fixture: &Fixture, request: Request) -> Response {
        let (response, body) = send(fixture, request);
        assert_error(&response, &body, StatusCode::UNAUTHORIZED, "invalid_client");
        response
    }

    #[test]
    fn refuses_a_public_client_presenting_only_its_client_id() {
        assert_invalid_client(
            &fixture(),
            request("grant_type=client_credentials&client_id=public", None),
        );
    }

    #[test]
    fn refuses_a_public_client_presenting_an_empty_client_secret() {
        assert_invalid_client(
            &fixture(),
            request(
                "grant_type=client_credentials&client_id=public&client_secret=",
                None,
            ),
        );
    }

    #[test]
    fn refuses_a_public_client_with_an_empty_basic_password() {
        let response = assert_invalid_client(
            &fixture(),
            request("grant_type=client_credentials", Some(("public", ""))),
        );
        assert!(response.headers().contains_key(WWW_AUTHENTICATE));
    }

    #[test]
    fn refuses_an_empty_basic_password_with_a_body_secret_as_two_methods() {
        let fixture = fixture();
        let (response, body) = send(
            &fixture,
            request(
                "grant_type=client_credentials&client_secret=junk",
                Some(("public", "")),
            ),
        );
        assert_error(&response, &body, StatusCode::BAD_REQUEST, "invalid_request");
        assert_eq!(
            body["error_description"],
            "multiple client authentication methods"
        );
    }

    #[test]
    fn refuses_a_public_client_presenting_a_secret_it_was_never_issued() {
        assert_invalid_client(
            &fixture(),
            request(
                "grant_type=client_credentials&client_id=public&client_secret=invented",
                None,
            ),
        );
    }

    #[test]
    fn refuses_a_confidential_client_that_omits_its_secret() {
        let fixture = fixture();
        for body in [
            "grant_type=client_credentials&client_id=machine",
            "grant_type=client_credentials&client_id=machine&client_secret=",
        ] {
            assert_invalid_client(&fixture, request(body, None));
        }
        assert!(fixture.generator.minted.lock().unwrap().is_empty());
    }

    #[test]
    fn issues_to_a_confidential_client_presenting_its_secret_in_the_body() {
        let fixture = fixture();
        let (response, body) = send(
            &fixture,
            request(
                "grant_type=client_credentials&client_id=machine&client_secret=machine-secret",
                None,
            ),
        );
        assert_eq!(response.status(), StatusCode::OK, "{body}");
        assert!(body["access_token"].is_string());
    }
}

mod resource_indicators {
    use super::*;

    fn bound(accept: &[Option<&'static str>]) -> (Fixture, Arc<Mutex<Vec<Judged>>>) {
        let (policy, judged) = targets(accept);
        (
            fixture_with(
                ClientCredentialsGrant::new().with_resource_indicators(policy),
                None,
            ),
            judged,
        )
    }

    fn encoded(value: &str) -> String {
        url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
    }

    #[test]
    fn binds_the_accepted_target_and_forwards_it_to_generation() {
        let (fixture, judged) = bound(&[Some(RESOURCE)]);
        let (response, body) = send(
            &fixture,
            request(
                &format!(
                    "grant_type=client_credentials&scope=read&resource={}",
                    encoded(RESOURCE)
                ),
                Some(("bot", "bot-secret")),
            ),
        );
        assert_eq!(response.status(), StatusCode::OK, "{body}");
        assert_eq!(stored(&fixture, &body).resource.as_deref(), Some(RESOURCE));
        assert_eq!(
            fixture.generator.minted.lock().unwrap()[0]
                .resource
                .as_deref(),
            Some(RESOURCE)
        );
        assert_eq!(
            *judged.lock().unwrap(),
            vec![Judged {
                user: Some("bot-account".to_owned()),
                resource: Some(RESOURCE.to_owned()),
                scope: Some("read".to_owned()),
                grant_type: "client_credentials".to_owned(),
            }]
        );
    }

    #[test]
    fn keeps_an_accepted_target_exactly_as_spelled() {
        let target = "https://API.example.com:/a%2fb?x=1";
        let (fixture, _) = bound(&[Some(target)]);
        let (response, body) = send(&fixture, machine(&format!("&resource={}", encoded(target))));
        assert_eq!(response.status(), StatusCode::OK, "{body}");
        assert_eq!(stored(&fixture, &body).resource.as_deref(), Some(target));
    }

    #[test]
    fn lets_the_policy_admit_no_target_without_binding_one() {
        let (fixture, judged) = bound(&[None]);
        let (response, body) = send(&fixture, machine(""));
        assert_eq!(response.status(), StatusCode::OK, "{body}");
        assert!(stored(&fixture, &body).resource.is_none());
        assert_eq!(judged.lock().unwrap()[0].resource, None);
    }

    #[test]
    fn checks_the_narrowed_scope_rather_than_the_requested_one() {
        let (policy, judged) = targets(&[Some(RESOURCE)]);
        let fixture = fixture_with(
            ClientCredentialsGrant::new().with_resource_indicators(policy),
            Some(Arc::new(Deciding::new(ScopeDecision::Grant(scope("read"))))),
        );
        let (response, body) = send(
            &fixture,
            machine(&format!(
                "&scope=read%20write&resource={}",
                encoded(RESOURCE)
            )),
        );
        assert_eq!(response.status(), StatusCode::OK, "{body}");
        assert_eq!(judged.lock().unwrap()[0].scope.as_deref(), Some("read"));
    }

    #[test]
    fn refuses_a_target_the_policy_does_not_accept() {
        let (fixture, judged) = bound(&[Some(RESOURCE)]);
        for body in [String::new(), format!("&resource={}", encoded(OTHER))] {
            let (response, body) = send(&fixture, machine(&body));
            assert_error(&response, &body, StatusCode::BAD_REQUEST, "invalid_target");
            assert_eq!(body["error_description"], "invalid resource");
        }
        assert_eq!(judged.lock().unwrap().len(), 2);
        assert!(fixture.generator.minted.lock().unwrap().is_empty());
    }

    #[test]
    fn refuses_a_malformed_or_repeated_target_before_the_policy() {
        let (fixture, judged) = bound(&[Some(RESOURCE)]);
        for resources in [
            vec!["".to_owned()],
            vec!["/workspaces/one".to_owned()],
            vec![format!("{RESOURCE}#private")],
            vec![RESOURCE.to_owned(), RESOURCE.to_owned()],
            vec![RESOURCE.to_owned(), OTHER.to_owned()],
        ] {
            let body = resources
                .iter()
                .map(|resource| format!("&resource={}", encoded(resource)))
                .collect::<String>();
            let (response, body) = send(&fixture, machine(&body));
            assert_error(&response, &body, StatusCode::BAD_REQUEST, "invalid_target");
            assert!(!body.to_string().contains(RESOURCE));
        }
        assert!(judged.lock().unwrap().is_empty());
        assert!(fixture.generator.minted.lock().unwrap().is_empty());
    }

    #[test]
    fn fails_closed_when_the_policy_errors() {
        let (mut policy, _) = targets(&[Some(RESOURCE)]);
        policy.fail = true;
        let fixture = fixture_with(
            ClientCredentialsGrant::new().with_resource_indicators(policy),
            None,
        );
        let (response, body) = send(
            &fixture,
            machine(&format!("&resource={}", encoded(RESOURCE))),
        );
        assert_error(
            &response,
            &body,
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
        );
        assert!(!body.to_string().contains("policy failed"));
        assert!(fixture.generator.minted.lock().unwrap().is_empty());
    }

    #[test]
    fn does_not_check_the_target_when_scope_acceptance_fails() {
        let (policy, judged) = targets(&[Some(RESOURCE)]);
        let fixture = fixture_with(
            ClientCredentialsGrant::new().with_resource_indicators(policy),
            Some(Arc::new(Deciding::new(ScopeDecision::Reject))),
        );
        let (response, body) = send(
            &fixture,
            machine(&format!("&resource={}", encoded(RESOURCE))),
        );
        assert_error(&response, &body, StatusCode::BAD_REQUEST, "invalid_scope");
        assert!(judged.lock().unwrap().is_empty());
    }

    #[test]
    fn ignores_resource_parameters_without_a_policy() {
        let fixture = fixture();
        let (response, body) = send(&fixture, machine("&resource=first&resource=second"));
        assert_eq!(response.status(), StatusCode::OK, "{body}");
        assert!(stored(&fixture, &body).resource.is_none());
        assert_eq!(fixture.generator.minted.lock().unwrap()[0].resource, None);
    }
}

mod shared_steps {
    use super::*;

    fn at(seconds: u64) -> SystemTime {
        now() + Duration::from_secs(seconds)
    }

    fn generate(
        policy: &Deciding,
        generator: &Recording,
        user: Option<&TestUser>,
        family_expires_at: Option<SystemTime>,
        refresh: bool,
    ) -> IssuedToken<App> {
        let client = client("machine");
        let event = AuthenticationContext {
            auth_time: Some(1_699_999_000),
            acr: None,
            amr: Some(vec!["pwd".to_owned()]),
        };
        let mut request = GenerateTokenRequest::new(&client);
        request.user = user;
        request.scope = Some(scope("read"));
        request.authentication_context = Some(&event);
        request.family_expires_at = family_expires_at;
        if !refresh {
            request.extensions.actor = Some(ActorClaim {
                sub: "actor".to_owned(),
                client_id: "agent".to_owned(),
                act: None,
            });
        }
        request.extensions.confirmation = Some(TokenConfirmation {
            jkt: "thumbprint".to_owned(),
        });
        let clock = At(now());
        block_on(generate_token(
            policy,
            generator,
            request,
            refresh.then_some(&clock as &dyn Clock),
        ))
        .unwrap()
    }

    #[test]
    fn starts_a_rotation_family_for_a_user_when_refresh_tokens_are_on() {
        let policy = Deciding::new(ScopeDecision::Accept);
        let generator = Recording::default();
        let owner = user("user-1");
        let issued = generate(&policy, &generator, Some(&owner), None, true);
        let refresh = issued.refresh_token().unwrap();
        assert!(!refresh.refresh_token.is_empty());
        assert_eq!(refresh.family_id.as_ref().unwrap().len(), 36);
        assert_eq!(refresh.family_created_at, Some(now()));
        assert_eq!(refresh.refresh_token_expires_at, Some(at(1_209_600)));
        assert_eq!(refresh.token.access_token_expires_at, Some(at(3600)));
        assert!(!refresh.token.access_token.is_empty());
        assert_eq!(refresh.token.scope, Some(scope("read")));
        assert_eq!(*generator.refresh_minted.lock().unwrap(), 1);
    }

    #[test]
    fn issues_no_refresh_token_without_a_user_or_without_the_setting() {
        let policy = Deciding::new(ScopeDecision::Accept);
        let generator = Recording::default();
        let owner = user("user-1");
        assert!(
            generate(&policy, &generator, None, None, true)
                .refresh_token()
                .is_none()
        );
        assert!(
            generate(&policy, &generator, Some(&owner), None, false)
                .refresh_token()
                .is_none()
        );
        assert_eq!(*generator.refresh_minted.lock().unwrap(), 0);
    }

    #[test]
    fn clamps_both_expiries_to_the_new_familys_end_before_generating() {
        let mut policy = Deciding::new(ScopeDecision::Accept);
        policy.family = Some(Duration::from_secs(600));
        let generator = Recording::default();
        let owner = user("user-1");
        let issued = generate(&policy, &generator, Some(&owner), None, true);
        let refresh = issued.refresh_token().unwrap();
        assert_eq!(refresh.token.access_token_expires_at, Some(at(600)));
        assert_eq!(refresh.refresh_token_expires_at, Some(at(600)));
        assert_eq!(
            generator.minted.lock().unwrap()[0].expires_at,
            Some(at(600))
        );
    }

    #[test]
    fn gives_unset_expiries_the_familys_end() {
        let mut policy = Deciding::new(ScopeDecision::Accept);
        policy.unexpiring = true;
        policy.family = Some(Duration::from_secs(600));
        let generator = Recording::default();
        let owner = user("user-1");
        let issued = generate(&policy, &generator, Some(&owner), None, true);
        let refresh = issued.refresh_token().unwrap();
        assert_eq!(refresh.token.access_token_expires_at, Some(at(600)));
        assert_eq!(refresh.refresh_token_expires_at, Some(at(600)));
        assert_eq!(
            generator.minted.lock().unwrap()[0].expires_at,
            Some(at(600))
        );
        policy.family = None;
        let uncapped = generate(&policy, &generator, Some(&owner), None, true);
        assert_eq!(uncapped.token().access_token_expires_at, None);
    }

    #[test]
    fn clamps_to_the_earlier_of_the_joined_and_new_family_ends() {
        let mut policy = Deciding::new(ScopeDecision::Accept);
        policy.family = Some(Duration::from_secs(600));
        let generator = Recording::default();
        let owner = user("user-1");
        let issued = generate(&policy, &generator, Some(&owner), Some(at(60)), true);
        assert_eq!(issued.token().access_token_expires_at, Some(at(60)));
        assert_eq!(
            issued.refresh_token().unwrap().refresh_token_expires_at,
            Some(at(60))
        );
        let later = generate(&policy, &generator, None, Some(at(7200)), false);
        assert_eq!(later.token().access_token_expires_at, Some(at(3600)));
    }

    #[test]
    fn issues_no_refresh_token_to_a_token_with_an_actor() {
        let policy = Deciding::new(ScopeDecision::Accept);
        let generator = Recording::default();
        let client = client("machine");
        let owner = user("user-1");
        let mut request = GenerateTokenRequest::new(&client);
        request.user = Some(&owner);
        request.extensions.actor = Some(ActorClaim {
            sub: "support-7".to_owned(),
            client_id: "support-console".to_owned(),
            act: None,
        });
        let clock = At(now());
        let issued = block_on(generate_token(
            &policy,
            &generator,
            request,
            Some(&clock as &dyn Clock),
        ))
        .unwrap();
        assert!(issued.refresh_token().is_none());
        assert_eq!(issued.token().actor.as_ref().unwrap().sub, "support-7");
    }

    #[test]
    fn carries_the_event_and_extensions_to_the_token_and_generator() {
        let policy = Deciding::new(ScopeDecision::Accept);
        let generator = Recording::default();
        let owner = user("user-1");
        let issued = generate(&policy, &generator, Some(&owner), None, false);
        let token = issued.token();
        assert_eq!(
            token.authentication_context.as_ref().unwrap().amr,
            Some(vec!["pwd".to_owned()])
        );
        assert_eq!(token.actor.as_ref().unwrap().sub, "actor");
        assert_eq!(token.confirmation.as_ref().unwrap().jkt, "thumbprint");
        let minted = generator.minted.lock().unwrap()[0].clone();
        assert_eq!(minted.user.as_deref(), Some("user-1"));
        assert!(minted.authentication_context.is_some());
        assert_eq!(minted.extensions.confirmation, token.confirmation);
    }

    #[test]
    fn drops_the_authentication_event_from_a_token_with_no_user() {
        let policy = Deciding::new(ScopeDecision::Accept);
        let generator = Recording::default();
        let issued = generate(&policy, &generator, None, None, false);
        assert!(issued.token().authentication_context.is_none());
        assert!(
            generator.minted.lock().unwrap()[0]
                .authentication_context
                .is_none()
        );
    }

    #[test]
    fn accepts_narrows_or_rejects_scope_per_the_policy() {
        let machine = client("machine");
        let accept = Deciding::new(ScopeDecision::Accept);
        assert_eq!(
            block_on(accept_scope::<App>(
                &accept,
                &machine,
                None,
                Some(scope("a b"))
            ))
            .unwrap(),
            Some(scope("a b"))
        );
        assert_eq!(
            block_on(accept_scope::<App>(&accept, &machine, None, None)).unwrap(),
            None
        );
        let narrow = Deciding::new(ScopeDecision::Grant(scope("a")));
        assert_eq!(
            block_on(accept_scope::<App>(&narrow, &machine, None, None)).unwrap(),
            Some(scope("a"))
        );
        let reject = Deciding::new(ScopeDecision::Reject);
        let error = block_on(accept_scope::<App>(&reject, &machine, None, None)).unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidScope);
        assert_eq!(error.description(), Some("scope required"));
    }

    #[test]
    fn parses_an_absent_or_empty_scope_as_none() {
        assert_eq!(parse_scope(None).unwrap(), None);
        assert_eq!(parse_scope(Some("")).unwrap(), None);
        assert_eq!(parse_scope(Some("read")).unwrap(), Some(scope("read")));
        assert_eq!(
            parse_scope(Some(" read")).unwrap_err().code(),
            ErrorCode::InvalidScope
        );
    }

    #[test]
    fn binding_extensions_carry_only_the_dpop_key() {
        let binding = TokenBinding::new(TokenConfirmation {
            jkt: "key".to_owned(),
        });
        let extensions = udibo_oauth2::authorization::grants::binding_extensions(Some(&binding));
        assert_eq!(extensions.confirmation.unwrap().jkt, "key");
        assert!(extensions.actor.is_none());
        assert_eq!(
            udibo_oauth2::authorization::grants::binding_extensions(None),
            AccessTokenExtensions::default()
        );
    }
}
