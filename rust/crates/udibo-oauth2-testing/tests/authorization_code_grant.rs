//! The authorization code grant, called directly and through the
//! authorization server's token endpoint, over the in-memory stores behind a
//! token store wrapper that can script the exchange's outcome.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests fail by panicking"
)]

use std::borrow::Cow;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use futures_executor::block_on;
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{Method, StatusCode};
use serde_json::Value;
use udibo_oauth2::authorization::grants::{
    AuthorizationCodeGrant, ClientCredentialsGrant, CodeReuseEvent, GenerateAuthorizationCode,
    OnCodeReuse, RefreshTokenGrant,
};
use udibo_oauth2::authorization::{
    AuthenticatedClient, AuthorizationCodeContext, AuthorizationServer, ClientAuthMethod,
    Endpoints, Form, Grant, IssuedToken, ServerContext, TokenBinding, TokenRequest,
};
use udibo_oauth2::basic_auth::encode_basic_auth;
use udibo_oauth2::crypto::sha256_hash;
use udibo_oauth2::dpop::{DpopOptions, MemoryDpopReplayStore};
use udibo_oauth2::error::{ErrorCode, OAuth2Error, ServiceError};
use udibo_oauth2::models::GrantType;
use udibo_oauth2::models::{
    AuthenticationContext, AuthorizationCode, Client, DeviceAuthorization, RefreshToken, Token,
    TokenConfirmation, User,
};
use udibo_oauth2::pkce::{ChallengeMethod, ChallengeMethods, generate_code_challenge};
use udibo_oauth2::scope::Scope;
use udibo_oauth2::secret::SecretString;
use udibo_oauth2::services::{
    AccessTokenRequest, AuthorizationCodeService, AuthorizationCodeTokenStore, ClientService,
    CodeExchange, DeviceCodeTokenStore, OpaqueTokenGenerator, RefreshTokenRequest,
    RefreshTokenStore, ResourceContext, ResourcePolicy, ResourcePolicyContext, StaticResolver,
    TokenGenerator, TokenPolicy, TokenReader, TokenStore, TokenTypeHint, async_trait,
};
use udibo_oauth2::{OAuth2Types, Request, Response};
use udibo_oauth2_testing::clock::ManualClock;
use udibo_oauth2_testing::{MemoryAuthorizationCodeService, MemoryContext, MemoryTokenStore};

#[path = "common/proof_key.rs"]
mod proof_key;
use proof_key::ProofKey;

const ISSUER: &str = "https://auth.example.com";
const START: u64 = 1_700_000_000;
const REDIRECT: &str = "https://app.example.com/callback";
const RESOURCE: &str = "https://api.example.com/workspaces/one";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const OTHER_VERIFIER: &str = "a-different-verifier-that-is-long-enough-1234567";

#[derive(Clone, Debug)]
struct TestClient(String);

impl Client for TestClient {
    fn id(&self) -> &str {
        &self.0
    }

    fn grants(&self) -> &[GrantType] {
        static GRANTS: std::sync::LazyLock<Vec<GrantType>> = std::sync::LazyLock::new(|| {
            vec![
                GrantType::AuthorizationCode,
                GrantType::RefreshToken,
                GrantType::ClientCredentials,
            ]
        });
        &GRANTS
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
}

fn start() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(START)
}

/// What the scripted store answers to the next exchange instead of
/// exchanging.
#[derive(Clone, Copy, Debug)]
enum Script {
    Claimed,
    Refused(ErrorCode),
    Fail(ErrorCode),
    Unexpected,
}

/// What another presentation of the same credential revokes.
enum Replay {
    Code(String),
    Family(String),
}

/// Which half of a new pair the store loses. It unbinds the refresh token it
/// keeps when it loses the access token.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Lost {
    Access,
    Refresh,
}

/// The in-memory store, with the exchange's outcome scriptable and
/// `revoke_code` calls counted.
struct Scripted {
    inner: Arc<MemoryTokenStore<App>>,
    script: Mutex<Option<Script>>,
    revoke_code_calls: AtomicUsize,
    drop_resource: AtomicBool,
    spend_on_exchange: Mutex<Option<Arc<MemoryAuthorizationCodeService<App>>>>,
    replay_on_read: Mutex<Option<Replay>>,
    lost: Mutex<Option<Lost>>,
    revoke_calls: AtomicUsize,
}

#[async_trait]
impl TokenReader<App> for Scripted {
    async fn get_token(&self, access_token: &str) -> Result<Option<Token<App>>, ServiceError> {
        let replay = self.replay_on_read.lock().unwrap().take();
        match replay {
            Some(Replay::Code(code)) => {
                let client = TestClient("app".to_owned());
                assert!(self.inner.revoke_code(&code, Some(&client), None).await?);
            }
            Some(Replay::Family(family)) => assert!(self.inner.revoke_family(&family).await?),
            None => {}
        }
        if *self.lost.lock().unwrap() == Some(Lost::Access) {
            return Ok(None);
        }
        self.inner.get_token(access_token).await
    }
}

#[async_trait]
impl TokenStore<App> for Scripted {
    async fn get_refresh_token(
        &self,
        refresh_token: &str,
    ) -> Result<Option<RefreshToken<App>>, ServiceError> {
        let lost = *self.lost.lock().unwrap();
        let mut token = self.inner.get_refresh_token(refresh_token).await?;
        match (lost, &mut token) {
            (Some(Lost::Refresh), _) => return Ok(None),
            (Some(Lost::Access), Some(token)) => token.token.confirmation = None,
            _ => {}
        }
        Ok(token)
    }

    async fn save(&self, token: Token<App>) -> Result<Token<App>, ServiceError> {
        self.inner.save(token).await
    }

    async fn save_refresh_token(
        &self,
        token: RefreshToken<App>,
    ) -> Result<RefreshToken<App>, ServiceError> {
        self.inner.save_refresh_token(token).await
    }

    async fn revoke(&self, value: &str, token_type: TokenTypeHint) -> Result<bool, ServiceError> {
        self.revoke_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.revoke(value, token_type).await
    }

    async fn get_revoked_refresh_token(
        &self,
        refresh_token: &str,
    ) -> Result<Option<RefreshToken<App>>, ServiceError> {
        self.inner.get_revoked_refresh_token(refresh_token).await
    }

    async fn revoke_family(&self, family_id: &str) -> Result<bool, ServiceError> {
        self.inner.revoke_family(family_id).await
    }

    async fn revoke_by_user(&self, user_id: &str) -> Result<bool, ServiceError> {
        self.inner.revoke_by_user(user_id).await
    }
}

#[async_trait]
impl AuthorizationCodeTokenStore<App> for Scripted {
    async fn exchange_code(
        &self,
        code: &str,
        authorization_code: &AuthorizationCode<App>,
        mut token: IssuedToken<App>,
    ) -> Result<CodeExchange<App>, ServiceError> {
        let spend = self.spend_on_exchange.lock().unwrap().take();
        if let Some(codes) = spend {
            codes.revoke(code).await?;
        }
        let script = self.script.lock().unwrap().take();
        match script {
            Some(Script::Claimed) => Ok(CodeExchange::Claimed),
            Some(Script::Refused(code)) => Ok(CodeExchange::Refused(OAuth2Error::new(
                code,
                "store refused",
            ))),
            Some(Script::Fail(code)) => Err(OAuth2Error::new(code, "store failed").into()),
            Some(Script::Unexpected) => Err(std::io::Error::other("connection reset").into()),
            None => {
                if self.drop_resource.load(Ordering::SeqCst) {
                    token.token_mut().resource = None;
                }
                self.inner
                    .exchange_code(code, authorization_code, token)
                    .await
            }
        }
    }

    async fn revoke_code(
        &self,
        code: &str,
        client: Option<&TestClient>,
        code_verifier_hash: Option<&str>,
    ) -> Result<bool, ServiceError> {
        self.revoke_code_calls.fetch_add(1, Ordering::SeqCst);
        self.inner
            .revoke_code(code, client, code_verifier_hash)
            .await
    }
}

#[async_trait]
impl DeviceCodeTokenStore<App> for Scripted {
    async fn exchange_device_code(
        &self,
        device_code: &str,
        authorization: &DeviceAuthorization<App>,
        token: IssuedToken<App>,
    ) -> Result<CodeExchange<App>, ServiceError> {
        self.inner
            .exchange_device_code(device_code, authorization, token)
            .await
    }
}

#[async_trait]
impl RefreshTokenStore<App> for Scripted {
    async fn rotate(
        &self,
        current: &RefreshToken<App>,
        next: RefreshToken<App>,
    ) -> Result<Option<RefreshToken<App>>, ServiceError> {
        self.inner.rotate(current, next).await
    }

    async fn has_live_refresh_token(&self, family_id: &str) -> Result<bool, ServiceError> {
        self.inner.has_live_refresh_token(family_id).await
    }

    async fn is_within_replay_grace(
        &self,
        tombstone: &RefreshToken<App>,
        grace: Duration,
    ) -> Result<bool, ServiceError> {
        self.inner.is_within_replay_grace(tombstone, grace).await
    }
}

/// Opaque tokens, or a `server_error` when told to fail.
#[derive(Default)]
struct Switchable(AtomicBool);

#[async_trait]
impl TokenGenerator<App> for Switchable {
    async fn generate_access_token(
        &self,
        request: &AccessTokenRequest<'_, App>,
    ) -> Result<SecretString, ServiceError> {
        if self.0.load(Ordering::SeqCst) {
            return Err(std::io::Error::other("generator failed").into());
        }
        OpaqueTokenGenerator.generate_access_token(request).await
    }

    async fn generate_refresh_token(
        &self,
        request: &RefreshTokenRequest<'_, App>,
    ) -> Result<SecretString, ServiceError> {
        OpaqueTokenGenerator.generate_refresh_token(request).await
    }
}

struct TestContext {
    memory: Arc<MemoryContext<App>>,
    store: Arc<Scripted>,
}

impl ResourceContext<App> for TestContext {
    type TokenReader = Scripted;

    fn token_reader(&self) -> &Scripted {
        &self.store
    }
}

impl ServerContext<App> for TestContext {
    type TokenStore = Scripted;

    fn issuer(&self) -> Option<&str> {
        self.memory.issuer()
    }

    fn endpoints(&self) -> &Endpoints {
        self.memory.endpoints()
    }

    fn client_service(&self) -> &dyn ClientService<App> {
        self.memory.client_service()
    }

    fn token_store(&self) -> &Scripted {
        &self.store
    }

    fn token_policy(&self) -> &dyn TokenPolicy<App> {
        self.memory.token_policy()
    }

    fn token_generator(&self) -> &dyn TokenGenerator<App> {
        self.memory.token_generator()
    }
}

impl AuthorizationCodeContext<App> for TestContext {
    fn authorization_code_service(&self) -> &dyn AuthorizationCodeService<App> {
        self.memory.authorization_code_service()
    }
}

type Context = Arc<TestContext>;

#[derive(Clone, Default)]
struct Reuses(Arc<Mutex<Vec<(String, String)>>>);

struct Recorder(Reuses, bool);

#[async_trait]
impl OnCodeReuse<App, Context> for Recorder {
    async fn on_code_reuse(
        &self,
        event: &CodeReuseEvent<App>,
        _context: &Context,
    ) -> Result<(), ServiceError> {
        self.0
            .0
            .lock()
            .unwrap()
            .push((event.code_hash.clone(), event.client.0.clone()));
        if self.1 {
            return Err(std::io::Error::other("hook failed").into());
        }
        Ok(())
    }
}

/// Accepts every resource.
struct AnyResource;

#[async_trait]
impl ResourcePolicy<App> for AnyResource {
    async fn accepted_resource(
        &self,
        _client: &TestClient,
        _user: Option<&TestUser>,
        _resource: Option<&str>,
        _scope: Option<&Scope>,
        _context: &ResourcePolicyContext,
    ) -> Result<bool, ServiceError> {
        Ok(true)
    }
}

#[derive(Default)]
struct Options {
    no_refresh: bool,
    no_pkce: bool,
    lookup_by_id: bool,
    resource_indicators: bool,
    failing_hook: bool,
    methods: Option<ChallengeMethods>,
}

struct Fixture {
    grant: AuthorizationCodeGrant<App, Context>,
    server: AuthorizationServer<App, StaticResolver<TestContext>>,
    context: Context,
    clock: Arc<ManualClock>,
    reuses: Reuses,
    generator: Arc<Switchable>,
}

fn grant_with(
    options: &Options,
    clock: &Arc<ManualClock>,
    reuses: &Reuses,
) -> AuthorizationCodeGrant<App, Context> {
    let mut grant = AuthorizationCodeGrant::new()
        .with_clock(clock.clone())
        .with_refresh_token(!options.no_refresh)
        .with_require_pkce(!options.no_pkce)
        .with_require_client_authentication(!options.lookup_by_id)
        .on_code_reuse(Recorder(reuses.clone(), options.failing_hook));
    if let Some(methods) = &options.methods {
        grant = grant.with_challenge_methods(methods.clone());
    }
    if options.resource_indicators {
        grant = grant.with_resource_indicators(AnyResource);
    }
    grant
}

fn fixture_with(options: Options) -> Fixture {
    let clock = Arc::new(ManualClock::new(start()));
    let mut memory = MemoryContext::<App>::with_clock(Some(ISSUER), clock.clone());
    let generator = Arc::new(Switchable::default());
    memory.generator = generator.clone();
    for (id, secret) in [("app", Some("secret")), ("other", Some("other-secret"))] {
        memory
            .clients
            .add(TestClient(id.to_owned()), secret, None)
            .unwrap();
    }
    for id in ["spa", "other-spa"] {
        memory
            .clients
            .add(TestClient(id.to_owned()), None, None)
            .unwrap();
    }
    memory
        .users
        .add(TestUser("user-1".to_owned()), "password")
        .unwrap();
    let memory = Arc::new(memory);
    let store = Arc::new(Scripted {
        inner: memory.tokens.clone(),
        script: Mutex::new(None),
        revoke_code_calls: AtomicUsize::new(0),
        drop_resource: AtomicBool::new(false),
        spend_on_exchange: Mutex::new(None),
        replay_on_read: Mutex::new(None),
        lost: Mutex::new(None),
        revoke_calls: AtomicUsize::new(0),
    });
    let resolver = StaticResolver::new(TestContext { memory, store });
    let context = block_on(
        <StaticResolver<TestContext> as udibo_oauth2::services::Resolver<App>>::resolve(
            &resolver,
            &http::Request::new(()).into_parts().0,
        ),
    )
    .unwrap();
    let reuses = Reuses::default();
    let server = AuthorizationServer::builder(resolver)
        .clock(clock.clone())
        .authorization_code(grant_with(&options, &clock, &reuses))
        .client_credentials(ClientCredentialsGrant::new())
        .refresh_token(RefreshTokenGrant::new().with_clock(clock.clone()))
        .dpop(DpopOptions::new(
            MemoryDpopReplayStore::new().with_clock(clock.clone()),
        ))
        .build()
        .unwrap();
    Fixture {
        grant: grant_with(&options, &clock, &reuses),
        server,
        context,
        clock,
        reuses,
        generator,
    }
}

fn fixture() -> Fixture {
    fixture_with(Options::default())
}

/// A saved code for `client`, with a PKCE challenge for [`VERIFIER`] and
/// [`REDIRECT`] unless `edit` changes them.
fn seed(fixture: &Fixture, client: &str, edit: impl FnOnce(&mut AuthorizationCode<App>)) -> String {
    let value = udibo_oauth2::crypto::random_token(16);
    let mut code = AuthorizationCode::new(
        value.clone(),
        start() + Duration::from_secs(600),
        TestClient(client.to_owned()),
        TestUser("user-1".to_owned()),
    );
    code.redirect_uri = Some(REDIRECT.to_owned());
    code.challenge = Some(generate_code_challenge(VERIFIER));
    code.challenge_method = Some("S256".to_owned());
    edit(&mut code);
    block_on(fixture.context.memory.codes.save(code)).unwrap();
    value
}

fn claimable(fixture: &Fixture, code: &str) -> bool {
    block_on(fixture.context.memory.codes.get(code))
        .unwrap()
        .is_some()
}

fn live(fixture: &Fixture, access_token: &str) -> bool {
    block_on(fixture.context.store.get_token(access_token))
        .unwrap()
        .is_some()
}

fn form(code: &str, extra: &str) -> String {
    format!("grant_type=authorization_code&code={code}{extra}")
}

fn pkce() -> String {
    format!("&redirect_uri={REDIRECT}&code_verifier={VERIFIER}")
}

/// Calls the grant directly for `client`, authenticated by `method`.
fn exchange(
    fixture: &Fixture,
    client: &str,
    method: ClientAuthMethod,
    body: &str,
    binding: Option<&TokenBinding>,
) -> Result<IssuedToken<App>, OAuth2Error> {
    let request = http::Request::new(Bytes::from(body.to_owned()));
    let form = Form::parse(body.as_bytes());
    block_on(Grant::<App, Context>::token(
        &fixture.grant,
        &TokenRequest::new(&request, &form),
        &fixture.context,
        &AuthenticatedClient::new(TestClient(client.to_owned()), method),
        binding,
    ))
}

fn app(fixture: &Fixture, body: &str) -> Result<IssuedToken<App>, OAuth2Error> {
    exchange(
        fixture,
        "app",
        ClientAuthMethod::ClientSecretBasic,
        body,
        None,
    )
}

fn assert_refused(
    outcome: Result<IssuedToken<App>, OAuth2Error>,
    code: ErrorCode,
    description: &str,
) {
    match outcome {
        Err(error) => {
            assert_eq!(error.code(), code, "{error}");
            assert_eq!(error.description(), Some(description), "{error}");
        }
        Ok(issued) => panic!("expected {description}, got {issued:?}"),
    }
}

fn request(client: Option<(&str, &str)>, body: &str) -> Request {
    let mut builder = http::Request::builder()
        .method(Method::POST)
        .uri(format!("{ISSUER}/token"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some((id, secret)) = client {
        builder = builder.header(AUTHORIZATION, encode_basic_auth(id, secret));
    }
    builder.body(Bytes::from(body.to_owned())).unwrap()
}

fn send(fixture: &Fixture, request: &Request) -> (Response, Value) {
    let response = block_on(fixture.server.handle_token_request(request));
    let body = serde_json::from_slice(response.body()).unwrap();
    (response, body)
}

fn authenticate(
    fixture: &Fixture,
    request: &Request,
) -> Result<AuthenticatedClient<App>, OAuth2Error> {
    let body = request.body().clone();
    let form = Form::parse(&body);
    block_on(Grant::<App, Context>::authenticate_client(
        &fixture.grant,
        &TokenRequest::new(request, &form),
        &fixture.context,
    ))
}

mod settings {
    use super::*;

    #[test]
    fn serves_authorization_code_with_its_single_valued_parameters() {
        let fixture = fixture();
        let grant: &dyn Grant<App, Context> = &fixture.grant;
        assert_eq!(grant.grant_type(), "authorization_code");
        assert!(grant.issues_id_token());
        assert_eq!(
            grant.singleton_parameters(),
            ["code", "redirect_uri", "code_verifier"]
        );
        assert!(fixture.grant.requires_pkce());
        assert!(fixture.grant.resource_policy().is_none());
    }

    #[test]
    fn allows_only_s256_by_default() {
        let grant = AuthorizationCodeGrant::<App, Context>::new();
        assert!(grant.challenge_methods().get(None).is_some());
        assert!(grant.challenge_methods().get(Some("S256")).is_some());
        assert!(grant.challenge_methods().get(Some("plain")).is_none());
        assert!(grant.challenge_methods().get(Some("toString")).is_none());
    }

    #[test]
    fn lists_authorization_code_first_in_metadata() {
        let fixture = fixture();
        let response = block_on(
            fixture.server.handle_metadata_request(
                &http::Request::get(format!("{ISSUER}/.well-known/oauth-authorization-server"))
                    .body(Bytes::new())
                    .unwrap(),
            ),
        );
        let body: Value = serde_json::from_slice(response.body()).unwrap();
        assert_eq!(
            body["grant_types_supported"][0], "authorization_code",
            "{body}"
        );
    }
}

mod verify_code {
    use super::*;

    fn code(challenge: Option<&str>, method: Option<&str>) -> AuthorizationCode<App> {
        let mut code = AuthorizationCode::new(
            "c",
            start(),
            TestClient("app".to_owned()),
            TestUser("user-1".to_owned()),
        );
        code.challenge = challenge.map(str::to_owned);
        code.challenge_method = method.map(str::to_owned);
        code
    }

    #[test]
    fn accepts_the_verifier_whose_s256_challenge_the_code_holds() {
        let fixture = fixture();
        let challenge = generate_code_challenge(VERIFIER);
        assert!(
            fixture
                .grant
                .verify_code(&code(Some(&challenge), Some("S256")), VERIFIER)
                .unwrap()
        );
        assert!(
            fixture
                .grant
                .verify_code(&code(Some(&challenge), None), VERIFIER)
                .unwrap(),
            "an omitted method means S256"
        );
    }

    #[test]
    fn refuses_another_verifier() {
        let fixture = fixture();
        let challenge = generate_code_challenge(VERIFIER);
        assert!(
            !fixture
                .grant
                .verify_code(&code(Some(&challenge), Some("S256")), OTHER_VERIFIER)
                .unwrap()
        );
    }

    #[test]
    fn matches_nothing_for_a_code_without_a_challenge() {
        let fixture = fixture();
        assert!(
            !fixture
                .grant
                .verify_code(&code(None, None), VERIFIER)
                .unwrap()
        );
    }

    #[test]
    fn answers_server_error_for_a_method_the_grant_does_not_allow() {
        let fixture = fixture();
        let error = fixture
            .grant
            .verify_code(&code(Some("x"), Some("plain")), VERIFIER)
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::Server);
        assert_eq!(
            error.description(),
            Some("code_challenge_method not implemented")
        );
    }

    struct Reverse;

    impl ChallengeMethod for Reverse {
        fn challenge(&self, verifier: &str) -> String {
            verifier.chars().rev().collect()
        }
    }

    #[test]
    fn exchanges_a_code_verified_by_a_method_the_application_added() {
        let mut methods = ChallengeMethods::default();
        methods.insert("reverse", Reverse);
        let fixture = fixture_with(Options {
            methods: Some(methods),
            ..Options::default()
        });
        let reversed: String = VERIFIER.chars().rev().collect();
        let client = TestClient("app".to_owned());
        let user = TestUser("user-1".to_owned());
        let mut options = GenerateAuthorizationCode::new(&client, &user);
        options.redirect_uri = Some(REDIRECT);
        options.challenge = Some(&reversed);
        options.challenge_method = Some("reverse");
        let code = block_on(
            fixture
                .grant
                .generate_authorization_code(options, &fixture.context),
        )
        .unwrap();
        assert!(app(&fixture, &form(code.code.expose_secret(), &pkce())).is_ok());
    }
}

mod generating {
    use super::*;

    #[test]
    fn saves_a_code_with_everything_it_was_given() {
        let fixture = fixture();
        let client = TestClient("app".to_owned());
        let user = TestUser("user-1".to_owned());
        let event = AuthenticationContext {
            auth_time: Some(START),
            acr: Some("urn:example:password".to_owned()),
            amr: Some(vec!["pwd".to_owned()]),
        };
        let mut options = GenerateAuthorizationCode::new(&client, &user);
        options.scope = Some("read".parse().unwrap());
        options.redirect_uri = Some(REDIRECT);
        let challenge = generate_code_challenge(VERIFIER);
        options.challenge = Some(&challenge);
        options.challenge_method = Some("S256");
        options.nonce = Some("nonce-1");
        options.authentication_context = Some(&event);

        let code = block_on(
            fixture
                .grant
                .generate_authorization_code(options, &fixture.context),
        )
        .unwrap();

        let stored = block_on(fixture.context.memory.codes.get(code.code.expose_secret()))
            .unwrap()
            .unwrap();
        assert_eq!(
            stored.scope.map(|scope| scope.to_string()).as_deref(),
            Some("read")
        );
        assert_eq!(stored.redirect_uri.as_deref(), Some(REDIRECT));
        assert_eq!(stored.challenge.as_deref(), Some(challenge.as_str()));
        assert_eq!(stored.challenge_method.as_deref(), Some("S256"));
        assert_eq!(stored.nonce.as_deref(), Some("nonce-1"));
        assert_eq!(stored.authentication_context, Some(event));
        assert_eq!(stored.resource, None);
    }

    #[test]
    fn only_registered_confidential_clients_may_use_the_nonce_exception() {
        let fixture = fixture_with(Options {
            no_pkce: true,
            ..Options::default()
        });
        let user = TestUser("user-1".to_owned());
        for id in ["unknown", "spa", "app"] {
            let client = TestClient(id.to_owned());
            let mut options = GenerateAuthorizationCode::new(&client, &user);
            options.scope = Some("openid".parse().unwrap());
            options.nonce = Some("nonce-1");
            let result = block_on(
                fixture
                    .grant
                    .generate_authorization_code(options, &fixture.context),
            );
            if id == "app" {
                assert_eq!(result.unwrap().nonce.as_deref(), Some("nonce-1"));
            } else {
                assert_eq!(result.unwrap_err().code(), ErrorCode::InvalidRequest);
            }
        }
    }

    #[test]
    fn rejects_invalid_challenges_and_unsupported_methods_on_custom_pages() {
        let fixture = fixture();
        let client = TestClient("app".to_owned());
        let user = TestUser("user-1".to_owned());
        for (challenge, method) in [("short", None), (VERIFIER, Some("unsupported"))] {
            let mut options = GenerateAuthorizationCode::new(&client, &user);
            options.challenge = Some(challenge);
            options.challenge_method = method;
            let error = block_on(
                fixture
                    .grant
                    .generate_authorization_code(options, &fixture.context),
            )
            .unwrap_err();
            assert_eq!(error.code(), ErrorCode::InvalidRequest);
        }
    }

    #[test]
    fn leaves_empty_optional_values_unset() {
        let fixture = fixture();
        let client = TestClient("app".to_owned());
        let user = TestUser("user-1".to_owned());
        let mut options = GenerateAuthorizationCode::new(&client, &user);
        options.redirect_uri = Some("");
        options.challenge = Some(VERIFIER);
        options.nonce = Some("");
        let code = block_on(
            fixture
                .grant
                .generate_authorization_code(options, &fixture.context),
        )
        .unwrap();
        assert_eq!(code.redirect_uri, None);
        assert_eq!(code.nonce, None);
    }

    #[test]
    fn refuses_a_resource_without_resource_indicators() {
        let fixture = fixture();
        let client = TestClient("app".to_owned());
        let user = TestUser("user-1".to_owned());
        let mut options = GenerateAuthorizationCode::new(&client, &user);
        options.resource = Some(RESOURCE);
        let error = block_on(
            fixture
                .grant
                .generate_authorization_code(options, &fixture.context),
        )
        .unwrap_err();
        assert_eq!(error.code(), ErrorCode::Server);
        assert_eq!(
            error.description(),
            Some("resource requires resource indicators")
        );
    }

    #[test]
    fn binds_the_resource_with_resource_indicators() {
        let fixture = fixture_with(Options {
            resource_indicators: true,
            ..Options::default()
        });
        let client = TestClient("app".to_owned());
        let user = TestUser("user-1".to_owned());
        let mut options = GenerateAuthorizationCode::new(&client, &user);
        options.resource = Some(RESOURCE);
        options.challenge = Some(VERIFIER);
        let code = block_on(
            fixture
                .grant
                .generate_authorization_code(options, &fixture.context),
        )
        .unwrap();
        assert_eq!(code.resource.as_deref(), Some(RESOURCE));
    }

    #[test]
    fn accepts_scope_through_the_contexts_token_policy() {
        let fixture = fixture();
        let scope = block_on(fixture.grant.accept_scope(
            &TestClient("app".to_owned()),
            &TestUser("user-1".to_owned()),
            Some("read".parse().unwrap()),
            &fixture.context,
        ))
        .unwrap();
        assert_eq!(
            scope.map(|scope| scope.to_string()).as_deref(),
            Some("read")
        );
    }
}

mod authenticating {
    use super::*;

    #[test]
    fn authenticates_a_confidential_client_by_its_secret() {
        let fixture = fixture();
        let client = authenticate(
            &fixture,
            &request(Some(("app", "secret")), &form("c", &pkce())),
        )
        .unwrap();
        assert_eq!(client.client.0, "app");
        assert_eq!(client.method, ClientAuthMethod::ClientSecretBasic);
    }

    #[test]
    fn requires_a_confidential_clients_secret_alongside_pkce() {
        let fixture = fixture();
        let error = authenticate(
            &fixture,
            &request(None, &format!("{}&client_id=app", form("c", &pkce()))),
        )
        .unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidClient);
    }

    #[test]
    fn accepts_a_public_client_by_client_id_with_pkce() {
        let fixture = fixture();
        let client = authenticate(
            &fixture,
            &request(None, &format!("{}&client_id=spa", form("c", &pkce()))),
        )
        .unwrap();
        assert_eq!(client.client.0, "spa");
        assert_eq!(client.method, ClientAuthMethod::None);
    }

    #[test]
    fn refuses_a_public_client_that_attaches_a_secret() {
        let fixture = fixture();
        let error = authenticate(
            &fixture,
            &request(Some(("spa", "made-up")), &form("c", &pkce())),
        )
        .unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidClient);
    }

    #[test]
    fn looks_a_client_up_by_id_under_the_legacy_opt_out() {
        let fixture = fixture_with(Options {
            lookup_by_id: true,
            ..Options::default()
        });
        let client = authenticate(
            &fixture,
            &request(Some(("app", "wrong")), &form("c", &pkce())),
        )
        .unwrap();
        assert_eq!(client.client.0, "app");
        assert_eq!(client.method, ClientAuthMethod::None);
        let error = authenticate(
            &fixture,
            &request(None, &format!("{}&client_id=missing", form("c", &pkce()))),
        )
        .unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidClient);
        assert_eq!(error.description(), Some("client authentication failed"));
    }

    #[test]
    fn authenticates_normally_on_an_empty_verifier_under_the_opt_out() {
        let fixture = fixture_with(Options {
            lookup_by_id: true,
            ..Options::default()
        });
        let error = authenticate(
            &fixture,
            &request(Some(("app", "wrong")), &form("c", "&code_verifier=")),
        )
        .unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidClient);
    }
}

mod exchanging {
    use super::*;

    #[test]
    fn requires_a_code() {
        let fixture = fixture();
        assert_refused(
            app(&fixture, "grant_type=authorization_code"),
            ErrorCode::InvalidRequest,
            "code parameter required",
        );
    }

    #[test]
    fn refuses_an_unknown_code() {
        let fixture = fixture();
        assert_refused(
            app(&fixture, &form("missing", &pkce())),
            ErrorCode::InvalidGrant,
            "invalid code",
        );
    }

    #[test]
    fn refuses_a_code_at_the_instant_it_expires() {
        let fixture = fixture();
        let code = seed(&fixture, "app", |_| {});
        fixture.clock.advance(Duration::from_secs(600));
        assert_refused(
            app(&fixture, &form(&code, &pkce())),
            ErrorCode::InvalidGrant,
            "invalid code",
        );
    }

    #[test]
    fn accepts_a_code_a_second_before_it_expires() {
        let fixture = fixture();
        let code = seed(&fixture, "app", |_| {});
        fixture.clock.advance(Duration::from_secs(599));
        assert!(app(&fixture, &form(&code, &pkce())).is_ok());
    }

    #[test]
    fn refuses_a_code_issued_to_another_client() {
        let fixture = fixture();
        let code = seed(&fixture, "other", |_| {});
        assert_refused(
            app(&fixture, &form(&code, &pkce())),
            ErrorCode::InvalidGrant,
            "code was issued to another client",
        );
    }

    #[test]
    fn issues_and_saves_a_token_with_a_refresh_token_spending_the_code() {
        let fixture = fixture();
        let code = seed(&fixture, "app", |code| {
            code.scope = Some("read write".parse().unwrap());
        });

        let issued = app(&fixture, &form(&code, &pkce())).unwrap();

        let token = issued.token();
        assert_eq!(token.client.0, "app");
        assert_eq!(token.user.as_ref().unwrap().0, "user-1");
        assert_eq!(
            token.scope.as_ref().map(ToString::to_string).as_deref(),
            Some("read write")
        );
        assert_eq!(
            token.code.as_ref().map(SecretString::expose_secret),
            Some(code.as_str())
        );
        assert_eq!(
            token.code_verifier_hash.as_deref(),
            Some(sha256_hash(VERIFIER).as_str())
        );
        assert!(live(&fixture, token.access_token.expose_secret()));
        let refresh = issued.refresh_token().expect("a refresh token by default");
        assert!(
            block_on(
                fixture
                    .context
                    .store
                    .get_refresh_token(refresh.refresh_token.expose_secret())
            )
            .unwrap()
            .is_some()
        );
        assert!(!claimable(&fixture, &code), "an exchanged code is spent");
    }

    #[test]
    fn issues_no_refresh_token_when_turned_off() {
        let fixture = fixture_with(Options {
            no_refresh: true,
            ..Options::default()
        });
        let code = seed(&fixture, "app", |_| {});
        let issued = app(&fixture, &form(&code, &pkce())).unwrap();
        assert!(matches!(issued, IssuedToken::Access(_)));
    }

    #[test]
    fn binds_the_token_to_the_requests_dpop_key() {
        let fixture = fixture();
        let code = seed(&fixture, "app", |_| {});
        let binding = TokenBinding::new(TokenConfirmation {
            jkt: "thumbprint".to_owned(),
        });
        let issued = exchange(
            &fixture,
            "app",
            ClientAuthMethod::ClientSecretBasic,
            &form(&code, &pkce()),
            Some(&binding),
        )
        .unwrap();
        assert_eq!(
            issued.token().confirmation.as_ref().map(|c| c.jkt.as_str()),
            Some("thumbprint")
        );
    }

    #[test]
    fn carries_the_codes_nonce_and_authentication_event() {
        let fixture = fixture();
        let event = AuthenticationContext {
            auth_time: Some(START),
            acr: Some("urn:example:password".to_owned()),
            amr: Some(vec!["pwd".to_owned()]),
        };
        let code = seed(&fixture, "app", |code| {
            code.nonce = Some("nonce-1".to_owned());
            code.authentication_context = Some(event.clone());
        });
        let issued = app(&fixture, &form(&code, &pkce())).unwrap();
        assert_eq!(issued.token().nonce.as_deref(), Some("nonce-1"));
        assert_eq!(issued.token().authentication_context, Some(event));
    }

    #[test]
    fn issues_a_token_through_the_token_endpoint() {
        let fixture = fixture();
        let code = seed(&fixture, "app", |_| {});
        let (response, body) = send(
            &fixture,
            &request(Some(("app", "secret")), &form(&code, &pkce())),
        );
        assert_eq!(response.status(), StatusCode::OK, "{body}");
        assert_eq!(body["token_type"], "Bearer");
        assert!(body["refresh_token"].is_string(), "{body}");
    }
}

mod pkce {
    use super::*;

    #[test]
    fn refuses_a_malformed_verifier_and_spends_the_code() {
        let fixture = fixture();
        let code = seed(&fixture, "app", |_| {});
        assert_refused(
            app(
                &fixture,
                &form(
                    &code,
                    &format!("&redirect_uri={REDIRECT}&code_verifier=short"),
                ),
            ),
            ErrorCode::InvalidRequest,
            "code_verifier must be 43-128 characters using [A-Z] / [a-z] / [0-9] / - / . / _ / ~",
        );
        assert!(!claimable(&fixture, &code));
    }

    #[test]
    fn refuses_a_verifier_that_does_not_match() {
        let fixture = fixture();
        let code = seed(&fixture, "app", |_| {});
        assert_refused(
            app(
                &fixture,
                &form(
                    &code,
                    &format!("&redirect_uri={REDIRECT}&code_verifier={OTHER_VERIFIER}"),
                ),
            ),
            ErrorCode::InvalidGrant,
            "code_verifier verification failed",
        );
    }

    #[test]
    fn requires_the_verifier_of_a_code_with_a_challenge() {
        let fixture = fixture_with(Options {
            no_pkce: true,
            ..Options::default()
        });
        let code = seed(&fixture, "app", |_| {});
        assert_refused(
            app(&fixture, &form(&code, &format!("&redirect_uri={REDIRECT}"))),
            ErrorCode::InvalidRequest,
            "code_verifier required",
        );
    }

    #[test]
    fn requires_pkce_by_default_for_a_code_without_a_challenge() {
        let fixture = fixture();
        let code = seed(&fixture, "app", |code| {
            code.challenge = None;
            code.challenge_method = None;
        });
        assert_refused(
            app(&fixture, &form(&code, &format!("&redirect_uri={REDIRECT}"))),
            ErrorCode::InvalidRequest,
            "PKCE is required for this grant",
        );
    }

    #[test]
    fn refuses_a_code_without_a_challenge_when_no_id_token_can_be_returned() {
        let fixture = fixture_with(Options {
            no_pkce: true,
            ..Options::default()
        });
        let code = seed(&fixture, "app", |code| {
            code.challenge = None;
            code.challenge_method = None;
            code.scope = Some("openid".parse().unwrap());
            code.nonce = Some("request".to_owned());
        });
        assert_refused(
            app(&fixture, &form(&code, &format!("&redirect_uri={REDIRECT}"))),
            ErrorCode::InvalidGrant,
            "invalid code",
        );
    }

    #[test]
    fn issues_no_token_for_a_method_the_grant_does_not_allow() {
        let fixture = fixture();
        let code = seed(&fixture, "app", |code| {
            code.challenge_method = Some("plain".to_owned());
        });
        assert_refused(
            app(&fixture, &form(&code, &pkce())),
            ErrorCode::Server,
            "code_challenge_method not implemented",
        );
        assert!(!claimable(&fixture, &code));
    }
}

mod redirect_uri {
    use super::*;

    #[test]
    fn requires_the_codes_redirect_uri() {
        let fixture = fixture();
        let code = seed(&fixture, "app", |_| {});
        assert_refused(
            app(
                &fixture,
                &form(&code, &format!("&code_verifier={VERIFIER}")),
            ),
            ErrorCode::InvalidGrant,
            "redirect_uri parameter required",
        );
    }

    #[test]
    fn refuses_another_redirect_uri() {
        let fixture = fixture();
        let code = seed(&fixture, "app", |_| {});
        assert_refused(
            app(
                &fixture,
                &form(
                    &code,
                    &format!("&redirect_uri=https://evil.example.com&code_verifier={VERIFIER}"),
                ),
            ),
            ErrorCode::InvalidGrant,
            "incorrect redirect_uri",
        );
    }

    #[test]
    fn refuses_a_redirect_uri_the_code_does_not_hold() {
        let fixture = fixture();
        let code = seed(&fixture, "app", |code| code.redirect_uri = None);
        assert_refused(
            app(&fixture, &form(&code, &pkce())),
            ErrorCode::InvalidGrant,
            "did not expect redirect_uri parameter",
        );
    }

    #[test]
    fn ignores_an_empty_redirect_uri_for_a_code_without_one() {
        let fixture = fixture();
        let code = seed(&fixture, "app", |code| code.redirect_uri = None);
        assert!(
            app(
                &fixture,
                &form(&code, &format!("&redirect_uri=&code_verifier={VERIFIER}"))
            )
            .is_ok()
        );
    }
}

mod resource {
    use super::*;

    fn bound_fixture() -> (Fixture, String) {
        let fixture = fixture_with(Options {
            resource_indicators: true,
            ..Options::default()
        });
        let code = seed(&fixture, "app", |code| {
            code.resource = Some(RESOURCE.to_owned());
        });
        (fixture, code)
    }

    #[test]
    fn binds_the_tokens_to_the_codes_resource() {
        let (fixture, code) = bound_fixture();
        let issued = app(&fixture, &form(&code, &pkce())).unwrap();
        assert_eq!(issued.token().resource.as_deref(), Some(RESOURCE));
    }

    #[test]
    fn accepts_a_request_that_repeats_the_codes_resource() {
        let (fixture, code) = bound_fixture();
        let issued = app(
            &fixture,
            &form(&code, &format!("{}&resource={RESOURCE}", pkce())),
        )
        .unwrap();
        assert_eq!(issued.token().resource.as_deref(), Some(RESOURCE));
    }

    #[test]
    fn refuses_another_resource_and_spends_the_code() {
        let (fixture, code) = bound_fixture();
        assert_refused(
            app(
                &fixture,
                &form(
                    &code,
                    &format!("{}&resource=https://api.example.com/other", pkce()),
                ),
            ),
            ErrorCode::InvalidTarget,
            "invalid resource",
        );
        assert!(!claimable(&fixture, &code));
    }

    #[test]
    fn refuses_a_resource_for_a_code_issued_without_one() {
        let fixture = fixture_with(Options {
            resource_indicators: true,
            ..Options::default()
        });
        let code = seed(&fixture, "app", |_| {});
        assert_refused(
            app(
                &fixture,
                &form(&code, &format!("{}&resource={RESOURCE}", pkce())),
            ),
            ErrorCode::InvalidTarget,
            "invalid resource",
        );
    }

    #[test]
    fn refuses_a_token_whose_store_dropped_the_resource() {
        let (fixture, code) = bound_fixture();
        fixture
            .context
            .store
            .drop_resource
            .store(true, Ordering::SeqCst);
        let error = app(&fixture, &form(&code, &pkce())).unwrap_err();
        assert_eq!(error.code(), ErrorCode::Server, "{error}");
    }
}

mod failures {
    use super::*;

    #[test]
    fn spends_the_code_when_a_check_fails_so_a_correct_retry_is_refused() {
        let fixture = fixture();
        let code = seed(&fixture, "app", |_| {});
        assert!(
            app(
                &fixture,
                &form(&code, &format!("&code_verifier={VERIFIER}"))
            )
            .is_err()
        );
        assert_refused(
            app(&fixture, &form(&code, &pkce())),
            ErrorCode::InvalidGrant,
            "invalid code",
        );
    }

    #[test]
    fn spends_the_code_when_issuing_its_token_fails() {
        let fixture = fixture();
        let code = seed(&fixture, "app", |_| {});
        fixture.generator.0.store(true, Ordering::SeqCst);
        assert_refused(
            app(&fixture, &form(&code, &pkce())),
            ErrorCode::Server,
            "unexpected error",
        );
        assert!(!claimable(&fixture, &code));
    }
}

mod replay {
    use super::*;

    fn exchanged(fixture: &Fixture, client: &str, method: ClientAuthMethod) -> (String, String) {
        let code = seed(fixture, client, |_| {});
        let issued = exchange(fixture, client, method, &form(&code, &pkce()), None).unwrap();
        (code, issued.token().access_token.expose_secret().to_owned())
    }

    fn reuses(fixture: &Fixture) -> Vec<(String, String)> {
        fixture.reuses.0.lock().unwrap().clone()
    }

    #[test]
    fn revokes_the_codes_tokens_when_its_own_client_replays_it() {
        let fixture = fixture();
        let (code, access) = exchanged(&fixture, "app", ClientAuthMethod::ClientSecretBasic);
        assert_refused(
            app(&fixture, &form(&code, &pkce())),
            ErrorCode::InvalidGrant,
            "code already used",
        );
        assert!(!live(&fixture, &access));
        assert_eq!(reuses(&fixture), [(sha256_hash(&code), "app".to_owned())]);
    }

    #[test]
    fn ends_the_refresh_token_issued_from_the_code() {
        let fixture = fixture();
        let code = seed(&fixture, "app", |_| {});
        let issued = app(&fixture, &form(&code, &pkce())).unwrap();
        let refresh = issued.refresh_token().unwrap().refresh_token.clone();
        assert!(app(&fixture, &form(&code, &pkce())).is_err());
        assert!(
            block_on(
                fixture
                    .context
                    .store
                    .get_refresh_token(refresh.expose_secret())
            )
            .unwrap()
            .is_none()
        );
    }

    #[test]
    fn refuses_and_revokes_a_dpop_token_missing_or_unbound_at_the_read_back() {
        let fixture = fixture();
        let key = ProofKey::new(9);
        let post = |jti: &str, body: &str| {
            let proof = key.sign(&serde_json::json!({
                "jti": jti, "htm": "POST", "htu": format!("{ISSUER}/token"), "iat": START,
            }));
            let mut request = request(Some(("app", "secret")), body);
            request.headers_mut().insert("DPoP", proof.parse().unwrap());
            send(&fixture, &request)
        };
        let bound = |code: &mut AuthorizationCode<App>| code.dpop_jkt = Some(key.jkt.clone());

        let (_, first) = post("first", &form(&seed(&fixture, "app", bound), &pkce()));
        let refresh = first["refresh_token"].as_str().unwrap();
        let family = block_on(fixture.context.store.get_refresh_token(refresh))
            .unwrap()
            .unwrap()
            .family_id
            .unwrap();
        let code = seed(&fixture, "app", bound);
        for (jti, body, replay) in [
            ("code", form(&code, &pkce()), Replay::Code(code.clone())),
            (
                "refresh",
                format!("grant_type=refresh_token&refresh_token={refresh}"),
                Replay::Family(family),
            ),
        ] {
            *fixture.context.store.replay_on_read.lock().unwrap() = Some(replay);
            let (response, body) = post(jti, &body);
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{jti}: {body}");
            assert_eq!(body["error"], "invalid_grant", "{jti}");
            assert!(body.get("access_token").is_none(), "{jti}");
        }

        for (jti, lost, body, status, error) in [
            (
                "unbound refresh",
                Lost::Access,
                form(&seed(&fixture, "app", bound), &pkce()),
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
            ),
            (
                "lost refresh",
                Lost::Refresh,
                form(&seed(&fixture, "app", bound), &pkce()),
                StatusCode::BAD_REQUEST,
                "invalid_grant",
            ),
            (
                "client credentials",
                Lost::Access,
                "grant_type=client_credentials".to_owned(),
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
            ),
        ] {
            *fixture.context.store.lost.lock().unwrap() = Some(lost);
            let revoked = fixture.context.store.revoke_calls.load(Ordering::SeqCst);
            let (response, body) = post(jti, &body);
            assert_eq!(response.status(), status, "{jti}: {body}");
            assert_eq!(body["error"], error, "{jti}");
            assert_eq!(
                fixture.context.store.revoke_calls.load(Ordering::SeqCst),
                revoked + 1,
                "{jti}"
            );
        }
    }

    #[test]
    fn revokes_nothing_when_another_client_replays_it() {
        let fixture = fixture();
        let (code, access) = exchanged(&fixture, "app", ClientAuthMethod::ClientSecretBasic);
        assert_refused(
            exchange(
                &fixture,
                "other",
                ClientAuthMethod::ClientSecretBasic,
                &form(&code, &pkce()),
                None,
            ),
            ErrorCode::InvalidGrant,
            "invalid code",
        );
        assert!(live(&fixture, &access));
        assert!(reuses(&fixture).is_empty());
        assert!(app(&fixture, &form(&code, &pkce())).is_err());
        assert!(
            !live(&fixture, &access),
            "the own client's replay still revokes"
        );
    }

    #[test]
    fn keeps_invalid_grant_when_the_hook_fails() {
        let fixture = fixture_with(Options {
            failing_hook: true,
            ..Options::default()
        });
        let (code, access) = exchanged(&fixture, "app", ClientAuthMethod::ClientSecretBasic);
        assert_refused(
            app(&fixture, &form(&code, &pkce())),
            ErrorCode::InvalidGrant,
            "code already used",
        );
        assert!(!live(&fixture, &access));
    }

    #[test]
    fn revokes_nothing_when_a_public_clients_replay_presents_no_verifier() {
        let fixture = fixture();
        let (code, access) = exchanged(&fixture, "spa", ClientAuthMethod::None);
        assert!(
            exchange(
                &fixture,
                "spa",
                ClientAuthMethod::None,
                &form(&code, &format!("&redirect_uri={REDIRECT}")),
                None
            )
            .is_err()
        );
        assert!(live(&fixture, &access));
        assert_eq!(
            fixture
                .context
                .store
                .revoke_code_calls
                .load(Ordering::SeqCst),
            0
        );
    }

    #[test]
    fn revokes_nothing_when_a_public_clients_replay_presents_another_verifier() {
        let fixture = fixture();
        let (code, access) = exchanged(&fixture, "spa", ClientAuthMethod::None);
        assert!(
            exchange(
                &fixture,
                "spa",
                ClientAuthMethod::None,
                &form(
                    &code,
                    &format!("&redirect_uri={REDIRECT}&code_verifier={OTHER_VERIFIER}")
                ),
                None,
            )
            .is_err()
        );
        assert!(live(&fixture, &access));
    }

    #[test]
    fn revokes_nothing_when_another_public_client_presents_the_redeeming_verifier() {
        let fixture = fixture();
        let (code, access) = exchanged(&fixture, "spa", ClientAuthMethod::None);
        assert!(
            exchange(
                &fixture,
                "other-spa",
                ClientAuthMethod::None,
                &form(&code, &pkce()),
                None
            )
            .is_err()
        );
        assert!(live(&fixture, &access));
    }

    #[test]
    fn revokes_when_a_public_clients_replay_presents_the_redeeming_verifier() {
        let fixture = fixture();
        let (code, access) = exchanged(&fixture, "spa", ClientAuthMethod::None);
        assert_refused(
            exchange(
                &fixture,
                "spa",
                ClientAuthMethod::None,
                &form(&code, &pkce()),
                None,
            ),
            ErrorCode::InvalidGrant,
            "code already used",
        );
        assert!(!live(&fixture, &access));
        assert_eq!(reuses(&fixture), [(sha256_hash(&code), "spa".to_owned())]);
    }

    #[test]
    fn revokes_on_a_confidential_clients_replay_without_a_verifier() {
        let fixture = fixture();
        let (code, access) = exchanged(&fixture, "app", ClientAuthMethod::ClientSecretBasic);
        assert!(app(&fixture, &form(&code, &format!("&redirect_uri={REDIRECT}"))).is_err());
        assert!(!live(&fixture, &access));
    }

    #[test]
    fn revokes_the_winners_tokens_when_a_failing_presentation_loses_the_claim() {
        let fixture = fixture();
        let code = seed(&fixture, "app", |_| {});
        let issued = app(&fixture, &form(&code, &pkce())).unwrap();
        // The code is spent, so a failing presentation that read it first
        // finds it claimed when it tries to consume it.
        block_on(fixture.context.memory.codes.save({
            let mut stale = AuthorizationCode::new(
                code.clone(),
                start() + Duration::from_secs(600),
                TestClient("app".to_owned()),
                TestUser("user-1".to_owned()),
            );
            stale.redirect_uri = Some(REDIRECT.to_owned());
            stale.challenge = Some(generate_code_challenge(VERIFIER));
            stale
        }))
        .unwrap();
        fixture
            .context
            .store
            .script
            .lock()
            .unwrap()
            .replace(Script::Claimed);
        assert_refused(
            app(&fixture, &form(&code, &pkce())),
            ErrorCode::InvalidGrant,
            "code already used",
        );
        assert!(!live(&fixture, issued.token().access_token.expose_secret()));
    }
}

/// Each authorization_code row of `spec/exchange.yaml`, replayed through the
/// grant by scripting the store's answer.
mod exchange_table {
    use super::*;

    struct Row {
        outcome: String,
        consume: bool,
        replay_check: String,
        error: Option<String>,
        description: Option<String>,
    }

    fn rows() -> Vec<Row> {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../spec/exchange.yaml");
        let text = std::fs::read_to_string(path).unwrap();
        let mut rows = Vec::new();
        let mut outcome = None;
        let mut only = None;
        let mut block: Option<Row> = None;
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(name) = trimmed.strip_prefix("- outcome: ") {
                outcome = Some(name.to_owned());
                only = None;
                continue;
            }
            if let Some(language) = trimmed.strip_prefix("only: ") {
                only = Some(language.to_owned());
                continue;
            }
            if let Some(row) = &mut block {
                if line.starts_with("        ") {
                    if trimmed.starts_with('#') {
                        continue;
                    }
                    let (key, value) = trimmed.split_once(": ").unwrap();
                    set(row, key, value);
                    continue;
                }
                rows.push(block.take().unwrap());
            }
            let Some(rest) = trimmed.strip_prefix("authorization_code:") else {
                continue;
            };
            if only.as_deref().is_some_and(|only| only != "rust") {
                continue;
            }
            let mut row = Row {
                outcome: outcome.clone().unwrap(),
                consume: false,
                replay_check: "false".to_owned(),
                error: None,
                description: None,
            };
            let rest = rest.trim();
            if rest.is_empty() {
                block = Some(row);
                continue;
            }
            for pair in rest.trim_matches(['{', '}']).split(',') {
                let (key, value) = pair.trim().split_once(": ").unwrap();
                set(&mut row, key, value);
            }
            rows.push(row);
        }
        rows.extend(block);
        rows
    }

    fn set(row: &mut Row, key: &str, value: &str) {
        match key {
            "consume" => row.consume = value == "true",
            "replay_check" => value.clone_into(&mut row.replay_check),
            "error" => row.error = (value != "null").then(|| value.to_owned()),
            "description" => row.description = Some(value.to_owned()),
            other => panic!("unknown exchange.yaml key {other}"),
        }
    }

    fn script_of(outcome: &str) -> Option<Script> {
        match outcome {
            "exchanged" => None,
            "claimed" => Some(Script::Claimed),
            "refused" => Some(Script::Refused(ErrorCode::InvalidGrant)),
            "refused_server_error" => Some(Script::Refused(ErrorCode::Server)),
            "failed_client_error" => Some(Script::Fail(ErrorCode::InvalidRequest)),
            "failed_server_error" => Some(Script::Fail(ErrorCode::TemporarilyUnavailable)),
            "failed_other" => Some(Script::Unexpected),
            other => panic!("no script for outcome {other}"),
        }
    }

    #[test]
    fn follows_every_row() {
        let rows = rows();
        assert_eq!(
            rows.iter()
                .map(|row| row.outcome.as_str())
                .collect::<Vec<_>>(),
            [
                "exchanged",
                "claimed",
                "refused",
                "refused_server_error",
                "failed_client_error",
                "failed_server_error",
                "failed_other",
            ]
        );
        assert_eq!(
            rows.iter()
                .filter_map(|row| row.description.as_deref())
                .collect::<Vec<_>>(),
            ["code already used"]
        );
        for row in rows {
            let fixture = fixture();
            let code = seed(&fixture, "app", |_| {});
            let script = script_of(&row.outcome);
            *fixture.context.store.script.lock().unwrap() = script;

            let outcome = app(&fixture, &form(&code, &pkce()));

            let name = &row.outcome;
            match (&row.error, outcome) {
                (None, Ok(_)) => {}
                (Some(expected), Err(error)) => {
                    let expected = match (expected.as_str(), script) {
                        ("store", Some(Script::Refused(code) | Script::Fail(code))) => code,
                        ("invalid_grant", _) => ErrorCode::InvalidGrant,
                        ("server_error", _) => ErrorCode::Server,
                        other => panic!("{name}: unexpected expectation {other:?}"),
                    };
                    assert_eq!(error.code(), expected, "{name}: {error}");
                    if let Some(description) = &row.description {
                        assert_eq!(error.description(), Some(description.as_str()), "{name}");
                    }
                }
                (expected, outcome) => panic!("{name}: expected {expected:?}, got {outcome:?}"),
            }
            assert_eq!(
                !claimable(&fixture, &code),
                row.consume || row.outcome == "exchanged",
                "{name}: consume"
            );
            let checked = fixture
                .context
                .store
                .revoke_code_calls
                .load(Ordering::SeqCst)
                > 0;
            let expected_check = match row.replay_check.as_str() {
                "true" => true,
                "false" | "lost_consume" => false,
                other => panic!("{name}: unknown replay_check {other}"),
            };
            assert_eq!(checked, expected_check, "{name}: replay_check");
            if !row.consume && matches!(row.error.as_deref(), Some("store" | "server_error")) {
                assert!(
                    app(&fixture, &form(&code, &pkce())).is_ok(),
                    "{name}: a failure that leaves the code claimable lets a retry succeed"
                );
            }
        }
    }

    #[test]
    fn fails_an_unexpected_store_error_as_a_redacted_server_error_keeping_the_code() {
        let fixture = fixture();
        let code = seed(&fixture, "app", |_| {});
        fixture
            .context
            .store
            .script
            .lock()
            .unwrap()
            .replace(Script::Unexpected);

        let (response, body) = send(
            &fixture,
            &request(Some(("app", "secret")), &form(&code, &pkce())),
        );

        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body["error"], "server_error");
        let text = format!(
            "{:?}{}",
            response.headers(),
            String::from_utf8_lossy(response.body())
        );
        assert!(
            !text.contains("connection reset") && !text.contains("unexpected error"),
            "the store's cause stays out of the response: {text}"
        );
        assert!(claimable(&fixture, &code), "nothing was consumed");
        assert_eq!(
            fixture
                .context
                .store
                .revoke_code_calls
                .load(Ordering::SeqCst),
            0
        );
        assert!(
            app(&fixture, &form(&code, &pkce())).is_ok(),
            "the retry succeeds"
        );
    }

    #[test]
    fn keeps_an_unexpected_store_errors_cause_as_its_source() {
        let fixture = fixture();
        let code = seed(&fixture, "app", |_| {});
        fixture
            .context
            .store
            .script
            .lock()
            .unwrap()
            .replace(Script::Unexpected);

        let error = app(&fixture, &form(&code, &pkce())).unwrap_err();

        assert_eq!(error.code(), ErrorCode::Server);
        assert_eq!(
            std::error::Error::source(&error).map(ToString::to_string),
            Some("connection reset".to_owned())
        );
    }

    #[test]
    fn checks_a_refused_exchange_for_replay_when_its_consume_finds_the_code_spent() {
        let fixture = fixture();
        let code = seed(&fixture, "app", |_| {});
        fixture
            .context
            .store
            .script
            .lock()
            .unwrap()
            .replace(Script::Refused(ErrorCode::InvalidGrant));
        fixture
            .context
            .store
            .spend_on_exchange
            .lock()
            .unwrap()
            .replace(fixture.context.memory.codes.clone());

        let error = app(&fixture, &form(&code, &pkce())).unwrap_err();

        assert_eq!(error.code(), ErrorCode::InvalidGrant);
        assert_eq!(
            fixture
                .context
                .store
                .revoke_code_calls
                .load(Ordering::SeqCst),
            1,
            "a lost consume checks for replay"
        );
    }
}
