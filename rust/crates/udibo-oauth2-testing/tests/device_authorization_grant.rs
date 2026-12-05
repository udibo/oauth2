//! The device authorization grant (RFC 8628): polling through the grant over
//! the in-memory stores with scriptable failures, the device authorization
//! endpoint, and every device_code row of `spec/exchange.yaml`.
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
use http::StatusCode;
use http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, PRAGMA};
use serde_json::Value;
use udibo_oauth2::authorization::grants::DeviceAuthorizationGrant;
use udibo_oauth2::authorization::{
    AuthenticatedClient, AuthorizationServer, ClientAuthMethod, DeviceAuthorizationContext,
    Endpoints, Form, Grant, IssuedToken, ServerContext, TokenBinding, TokenRequest,
};
use udibo_oauth2::basic_auth::encode_basic_auth;
use udibo_oauth2::clock::Clock;
use udibo_oauth2::error::{ErrorCode, OAuth2Error, ServiceError};
use udibo_oauth2::models::GrantType;
use udibo_oauth2::models::{
    Client, DeviceAuthorization, RefreshToken, Token, TokenConfirmation, User,
};
use udibo_oauth2::scope::BasicScope;
use udibo_oauth2::secret::SecretString;
use udibo_oauth2::services::{
    AccessTokenRequest, ClientService, CodeExchange, DefaultTokenPolicy, DeviceAuthorizationKey,
    DeviceAuthorizationService, DeviceCodeTokenStore, RefreshTokenRequest, ResourceContext,
    ScopeDecision, StaticResolver, TokenGenerator, TokenPolicy, TokenReader, TokenStore,
    TokenTypeHint, async_trait,
};
use udibo_oauth2::{OAuth2Types, Request, Response};
use udibo_oauth2_testing::{MemoryContext, MemoryDeviceAuthorizationService, MemoryTokenStore};

const ISSUER: &str = "https://auth.example.com";
const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
const VERIFY: &str = "https://auth.example.com/device";
const START: u64 = 1_767_225_600;

#[derive(Clone, Debug, PartialEq)]
struct TestClient(String);

impl Client for TestClient {
    fn id(&self) -> &str {
        &self.0
    }

    fn grants(&self) -> &[GrantType] {
        static GRANTS: std::sync::OnceLock<Vec<GrantType>> = std::sync::OnceLock::new();
        if self.0 == "web" {
            return &[];
        }
        GRANTS.get_or_init(|| vec![GrantType::DeviceCode])
    }
}

#[derive(Clone, Debug, PartialEq)]
struct TestUser;

impl User for TestUser {
    fn id(&self) -> Cow<'_, str> {
        Cow::Borrowed("user-1")
    }

    fn username(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed("ada"))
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

impl Now {
    fn advance(&self, by: Duration) {
        *self.0.lock().unwrap() += by;
    }
}

fn start() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(START)
}

fn scope(text: &str) -> BasicScope {
    text.parse().unwrap()
}

#[derive(Clone, Copy, Debug)]
enum Script {
    Claimed,
    Refused(ErrorCode),
    Fail(ErrorCode),
    Unexpected,
}

/// The in-memory token store with the device exchange scriptable.
struct Scripted {
    inner: Arc<MemoryTokenStore<App>>,
    script: Mutex<Option<Script>>,
}

#[async_trait]
impl TokenReader<App> for Scripted {
    async fn get_token(&self, access_token: &str) -> Result<Option<Token<App>>, ServiceError> {
        self.inner.get_token(access_token).await
    }
}

#[async_trait]
impl TokenStore<App> for Scripted {
    async fn get_refresh_token(
        &self,
        refresh_token: &str,
    ) -> Result<Option<RefreshToken<App>>, ServiceError> {
        self.inner.get_refresh_token(refresh_token).await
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
impl DeviceCodeTokenStore<App> for Scripted {
    async fn exchange_device_code(
        &self,
        device_code: &str,
        authorization: &DeviceAuthorization<App>,
        token: IssuedToken<App>,
    ) -> Result<CodeExchange<App>, ServiceError> {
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
                self.inner
                    .exchange_device_code(device_code, authorization, token)
                    .await
            }
        }
    }
}

/// How the device service's next poll write fails.
#[derive(Clone, Copy, Debug)]
enum PollFault {
    /// The write fails; the record stays.
    Fail,
    /// Another poll claims the record, then the write fails.
    Claimed,
    /// The write and the re-read both fail.
    Down,
}

/// The in-memory device service with scriptable poll writes and counted
/// revokes.
struct Devices {
    inner: Arc<MemoryDeviceAuthorizationService<App>>,
    poll_fault: Mutex<Option<PollFault>>,
    down: Mutex<bool>,
    fail_revoke: Mutex<bool>,
    polls: AtomicUsize,
}

#[async_trait]
impl DeviceAuthorizationService<App> for Devices {
    fn lifetime(&self) -> Duration {
        self.inner.lifetime()
    }

    fn interval(&self) -> Duration {
        self.inner.interval()
    }

    async fn generate_device_code(
        &self,
        client: &TestClient,
        scope: Option<&BasicScope>,
    ) -> Result<String, ServiceError> {
        self.inner.generate_device_code(client, scope).await
    }

    async fn generate_user_code(
        &self,
        client: &TestClient,
        scope: Option<&BasicScope>,
    ) -> Result<String, ServiceError> {
        self.inner.generate_user_code(client, scope).await
    }

    async fn expires_at(
        &self,
        client: &TestClient,
        scope: Option<&BasicScope>,
    ) -> Result<SystemTime, ServiceError> {
        self.inner.expires_at(client, scope).await
    }

    async fn save(
        &self,
        authorization: DeviceAuthorization<App>,
    ) -> Result<DeviceAuthorization<App>, ServiceError> {
        self.inner.save(authorization).await
    }

    async fn get_by_device_code(
        &self,
        device_code: &str,
    ) -> Result<Option<DeviceAuthorization<App>>, ServiceError> {
        if *self.down.lock().unwrap() {
            return Err(OAuth2Error::new(ErrorCode::Server, "re-read failed").into());
        }
        self.inner.get_by_device_code(device_code).await
    }

    async fn get_by_user_code(
        &self,
        user_code: &str,
    ) -> Result<Option<DeviceAuthorization<App>>, ServiceError> {
        self.inner.get_by_user_code(user_code).await
    }

    async fn approve(
        &self,
        key: DeviceAuthorizationKey<'_>,
        user: TestUser,
        scope: Option<BasicScope>,
    ) -> Result<DeviceAuthorization<App>, ServiceError> {
        self.inner.approve(key, user, scope).await
    }

    async fn deny(
        &self,
        key: DeviceAuthorizationKey<'_>,
    ) -> Result<DeviceAuthorization<App>, ServiceError> {
        self.inner.deny(key).await
    }

    async fn update_last_polled(
        &self,
        key: DeviceAuthorizationKey<'_>,
        interval: Duration,
    ) -> Result<DeviceAuthorization<App>, ServiceError> {
        self.polls.fetch_add(1, Ordering::SeqCst);
        let fault = self.poll_fault.lock().unwrap().take();
        match fault {
            None => self.inner.update_last_polled(key, interval).await,
            Some(PollFault::Fail) => {
                Err(OAuth2Error::new(ErrorCode::Server, "write failed").into())
            }
            Some(PollFault::Claimed) => {
                self.inner.revoke(key).await?;
                Err(OAuth2Error::new(ErrorCode::Server, "write failed").into())
            }
            Some(PollFault::Down) => {
                *self.down.lock().unwrap() = true;
                Err(OAuth2Error::new(ErrorCode::Server, "write failed").into())
            }
        }
    }

    async fn revoke(&self, key: DeviceAuthorizationKey<'_>) -> Result<bool, ServiceError> {
        if *self.fail_revoke.lock().unwrap() {
            return Err(OAuth2Error::new(ErrorCode::Server, "revoke failed").into());
        }
        self.inner.revoke(key).await
    }
}

/// What the policy answers.
#[derive(Clone, Debug)]
enum Decide {
    Accept,
    Reject,
    Grant(&'static str),
    Fail,
}

struct Policy {
    inner: DefaultTokenPolicy,
    decide: Mutex<Decide>,
    asked: Mutex<Vec<(Option<TestUser>, Option<String>)>>,
}

#[async_trait]
impl TokenPolicy<App> for Policy {
    async fn accepted_scope(
        &self,
        _client: &TestClient,
        user: Option<&TestUser>,
        scope: Option<&BasicScope>,
    ) -> Result<ScopeDecision<BasicScope>, ServiceError> {
        self.asked
            .lock()
            .unwrap()
            .push((user.cloned(), scope.map(ToString::to_string)));
        match self.decide.lock().unwrap().clone() {
            Decide::Accept => Ok(ScopeDecision::Accept),
            Decide::Reject => Ok(ScopeDecision::Reject),
            Decide::Grant(text) => Ok(ScopeDecision::Grant(scope_of(text))),
            Decide::Fail => Err(OAuth2Error::new(ErrorCode::Server, "policy down").into()),
        }
    }

    async fn access_token_expires_at(
        &self,
        client: &TestClient,
        user: Option<&TestUser>,
        scope: Option<&BasicScope>,
    ) -> Result<Option<SystemTime>, ServiceError> {
        TokenPolicy::<App>::access_token_expires_at(&self.inner, client, user, scope).await
    }

    async fn refresh_token_expires_at(
        &self,
        client: &TestClient,
        user: &TestUser,
        scope: Option<&BasicScope>,
    ) -> Result<Option<SystemTime>, ServiceError> {
        TokenPolicy::<App>::refresh_token_expires_at(&self.inner, client, user, scope).await
    }

    async fn refresh_token_family_expires_at(
        &self,
        client: &TestClient,
        user: Option<&TestUser>,
        family_created_at: SystemTime,
        scope: Option<&BasicScope>,
    ) -> Result<Option<SystemTime>, ServiceError> {
        TokenPolicy::<App>::refresh_token_family_expires_at(
            &self.inner,
            client,
            user,
            family_created_at,
            scope,
        )
        .await
    }
}

fn scope_of(text: &str) -> BasicScope {
    scope(text)
}

struct Failing;

#[async_trait]
impl TokenGenerator<App> for Failing {
    async fn generate_access_token(
        &self,
        _request: &AccessTokenRequest<'_, App>,
    ) -> Result<SecretString, ServiceError> {
        Err(OAuth2Error::new(ErrorCode::Server, "generator failed").into())
    }

    async fn generate_refresh_token(
        &self,
        _request: &RefreshTokenRequest<'_, App>,
    ) -> Result<SecretString, ServiceError> {
        Err(OAuth2Error::new(ErrorCode::Server, "generator failed").into())
    }
}

struct TestContext {
    fail_generate: Mutex<bool>,
    memory: Arc<MemoryContext<App>>,
    store: Arc<Scripted>,
    devices: Arc<Devices>,
    policy: Arc<Policy>,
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
        &*self.policy
    }

    fn token_generator(&self) -> &dyn TokenGenerator<App> {
        if *self.fail_generate.lock().unwrap() {
            return &Failing;
        }
        self.memory.token_generator()
    }
}

impl DeviceAuthorizationContext<App> for TestContext {
    fn device_authorization_service(&self) -> &dyn DeviceAuthorizationService<App> {
        &*self.devices
    }

    fn verification_uri(&self) -> Option<&str> {
        Some(VERIFY)
    }
}

struct Fixture {
    grant: DeviceAuthorizationGrant<App>,
    context: TestContext,
    clock: Arc<Now>,
}

fn fixture_with(
    grant: impl FnOnce(DeviceAuthorizationGrant<App>) -> DeviceAuthorizationGrant<App>,
) -> Fixture {
    let clock = Arc::new(Now(Mutex::new(start())));
    let memory = MemoryContext::<App>::with_clock(Some(ISSUER), clock.clone());
    for id in ["app", "other"] {
        memory
            .clients
            .add(TestClient(id.to_owned()), Some("secret"), None)
            .unwrap();
    }
    memory.users.add(TestUser, "password").unwrap();
    let memory = Arc::new(memory);
    let context = TestContext {
        fail_generate: Mutex::new(false),
        store: Arc::new(Scripted {
            inner: memory.tokens.clone(),
            script: Mutex::new(None),
        }),
        devices: Arc::new(Devices {
            inner: memory.devices.clone(),
            poll_fault: Mutex::new(None),
            down: Mutex::new(false),
            fail_revoke: Mutex::new(false),
            polls: AtomicUsize::new(0),
        }),
        policy: Arc::new(Policy {
            inner: DefaultTokenPolicy::new().with_clock(clock.clone()),
            decide: Mutex::new(Decide::Accept),
            asked: Mutex::new(Vec::new()),
        }),
        memory,
    };
    Fixture {
        grant: grant(DeviceAuthorizationGrant::new().with_clock(clock.clone())),
        context,
        clock,
    }
}

fn fixture() -> Fixture {
    fixture_with(|grant| grant)
}

impl Fixture {
    /// A pending authorization for `client`, returning its device and user
    /// codes.
    fn start(&self, client: &str, requested: Option<&str>) -> (String, String) {
        let authorization = block_on(self.grant.initiate_device_authorization(
            &TestClient(client.to_owned()),
            &self.context,
            requested.map(scope),
        ))
        .unwrap();
        (
            authorization.device_code.expose_secret().to_owned(),
            authorization.user_code.expose_secret().to_owned(),
        )
    }

    fn approve(&self, user_code: &str, approved: Option<&str>) {
        block_on(self.context.memory.devices.approve(
            DeviceAuthorizationKey::UserCode(user_code),
            TestUser,
            approved.map(scope),
        ))
        .unwrap();
    }

    /// An approved authorization for `app` with `requested` scope.
    fn approved(&self, requested: Option<&str>) -> String {
        let (device_code, user_code) = self.start("app", requested);
        self.approve(&user_code, None);
        device_code
    }

    fn poll_as(
        &self,
        client: &str,
        body: &str,
        binding: Option<&TokenBinding>,
    ) -> Result<IssuedToken<App>, OAuth2Error> {
        let request = http::Request::new(Bytes::from(body.to_owned()));
        let form = Form::parse(body.as_bytes());
        block_on(Grant::<App, TestContext>::token(
            &self.grant,
            &TokenRequest::new(&request, &form),
            &self.context,
            &AuthenticatedClient::new(
                TestClient(client.to_owned()),
                ClientAuthMethod::ClientSecretBasic,
            ),
            binding,
        ))
    }

    fn poll(&self, device_code: &str) -> Result<IssuedToken<App>, OAuth2Error> {
        self.poll_as(
            "app",
            &format!("grant_type={DEVICE_GRANT}&device_code={device_code}"),
            None,
        )
    }

    fn stored(&self, device_code: &str) -> Option<DeviceAuthorization<App>> {
        block_on(self.context.memory.devices.get_by_device_code(device_code)).unwrap()
    }

    fn wait_interval(&self) {
        self.clock.advance(Duration::from_secs(5));
    }
}

fn code_of(result: Result<IssuedToken<App>, OAuth2Error>) -> (ErrorCode, String) {
    let error = result.unwrap_err();
    (
        error.code(),
        error.description().unwrap_or_default().to_owned(),
    )
}

fn refused(code: ErrorCode, description: &str) -> (ErrorCode, String) {
    (code, description.to_owned())
}

#[test]
fn starts_a_pending_authorization_with_both_codes_the_scope_and_the_interval() {
    let fixture = fixture();
    let (device_code, user_code) = fixture.start("app", Some("read"));
    assert!(!device_code.is_empty() && !user_code.is_empty());
    let stored = fixture.stored(&device_code).unwrap();
    assert_eq!(stored.scope, Some(scope("read")));
    assert_eq!(stored.interval, Duration::from_secs(5));
    assert_eq!(stored.expires_at, start() + Duration::from_secs(1800));
    assert!(!stored.authorized && !stored.denied && stored.last_polled.is_none());
    let (unscoped, _) = fixture.start("app", None);
    assert_eq!(fixture.stored(&unscoped).unwrap().scope, None);
}

#[test]
fn issues_tokens_with_a_refresh_token_once_the_user_approves_and_spends_the_code() {
    let fixture = fixture();
    let device_code = fixture.approved(Some("read"));
    let issued = fixture.poll(&device_code).unwrap();
    let token = issued.token();
    assert_eq!(token.user, Some(TestUser));
    assert_eq!(token.scope, Some(scope("read")));
    assert!(matches!(issued, IssuedToken::WithRefresh(_)));
    assert!(fixture.stored(&device_code).is_none());
    assert!(
        block_on(
            fixture
                .context
                .store
                .get_token(token.access_token.expose_secret())
        )
        .unwrap()
        .is_some()
    );
    assert_eq!(
        code_of(fixture.poll(&device_code)),
        refused(ErrorCode::InvalidGrant, "invalid device_code")
    );
}

#[test]
fn issues_no_refresh_token_when_refresh_tokens_are_off() {
    let fixture = fixture_with(|grant| grant.with_refresh_token(false));
    let issued = fixture.poll(&fixture.approved(None)).unwrap();
    assert!(matches!(issued, IssuedToken::Access(_)));
    assert_eq!(issued.token().scope, None);
}

#[test]
fn binds_the_token_to_the_requests_dpop_key() {
    let fixture = fixture();
    let confirmation = TokenConfirmation {
        jkt: "thumbprint".to_owned(),
    };
    let issued = fixture
        .poll_as(
            "app",
            &format!(
                "grant_type={DEVICE_GRANT}&device_code={}",
                fixture.approved(None)
            ),
            Some(&TokenBinding::new(confirmation.clone())),
        )
        .unwrap();
    assert_eq!(issued.token().confirmation, Some(confirmation));
}

#[test]
fn refuses_a_missing_or_unknown_device_code() {
    let fixture = fixture();
    assert_eq!(
        code_of(fixture.poll_as("app", &format!("grant_type={DEVICE_GRANT}"), None)),
        refused(ErrorCode::InvalidRequest, "device_code parameter required")
    );
    assert_eq!(
        code_of(fixture.poll("never-issued")),
        refused(ErrorCode::InvalidGrant, "invalid device_code")
    );
}

#[test]
fn answers_authorization_pending_and_records_each_poll_before_approval() {
    let fixture = fixture();
    let (device_code, _) = fixture.start("app", None);
    assert_eq!(
        code_of(fixture.poll(&device_code)),
        refused(
            ErrorCode::AuthorizationPending,
            "authorization request is pending user approval"
        )
    );
    assert_eq!(
        fixture.stored(&device_code).unwrap().last_polled,
        Some(start())
    );
    fixture.wait_interval();
    assert_eq!(
        code_of(fixture.poll(&device_code)).0,
        ErrorCode::AuthorizationPending
    );
    assert_eq!(
        fixture.stored(&device_code).unwrap().last_polled,
        Some(start() + Duration::from_secs(5))
    );
}

#[test]
fn answers_slow_down_inside_the_interval_and_raises_it_by_five_seconds() {
    let fixture = fixture();
    let (device_code, _) = fixture.start("app", None);
    let _ = fixture.poll(&device_code);
    fixture.clock.advance(Duration::from_secs(4));
    assert_eq!(
        code_of(fixture.poll(&device_code)),
        refused(ErrorCode::SlowDown, "polling too frequently")
    );
    assert_eq!(
        fixture.stored(&device_code).unwrap().interval,
        Duration::from_secs(10)
    );
    fixture.clock.advance(Duration::from_secs(9));
    assert_eq!(code_of(fixture.poll(&device_code)).0, ErrorCode::SlowDown);
    assert_eq!(
        fixture.stored(&device_code).unwrap().interval,
        Duration::from_secs(15)
    );
    fixture.clock.advance(Duration::from_secs(15));
    assert_eq!(
        code_of(fixture.poll(&device_code)).0,
        ErrorCode::AuthorizationPending
    );
}

#[test]
fn answers_access_denied_with_status_400_and_spends_a_denied_code_without_recording_a_poll() {
    let fixture = fixture();
    let (device_code, user_code) = fixture.start("app", None);
    block_on(
        fixture
            .context
            .memory
            .devices
            .deny(DeviceAuthorizationKey::UserCode(&user_code)),
    )
    .unwrap();
    let error = fixture.poll(&device_code).unwrap_err();
    assert_eq!(error.code(), ErrorCode::AccessDenied);
    assert_eq!(error.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        error.description(),
        Some("authorization request was denied")
    );
    assert!(fixture.stored(&device_code).is_none());
    assert_eq!(fixture.context.devices.polls.load(Ordering::SeqCst), 0);
}

#[test]
fn answers_slow_down_before_reading_a_denial_and_keeps_the_denied_code() {
    let fixture = fixture();
    let (device_code, user_code) = fixture.start("app", None);
    let _ = fixture.poll(&device_code);
    block_on(
        fixture
            .context
            .memory
            .devices
            .deny(DeviceAuthorizationKey::UserCode(&user_code)),
    )
    .unwrap();
    fixture.clock.advance(Duration::from_secs(1));
    assert_eq!(code_of(fixture.poll(&device_code)).0, ErrorCode::SlowDown);
    assert!(fixture.stored(&device_code).is_some());
}

/// A record saved directly, bypassing approval.
fn save_raw(fixture: &Fixture, edit: impl FnOnce(&mut DeviceAuthorization<App>)) -> String {
    let mut authorization = DeviceAuthorization::new(
        "raw-device-code",
        "RAWC-ODES",
        start() + Duration::from_secs(600),
        TestClient("app".to_owned()),
        Duration::from_secs(5),
    );
    edit(&mut authorization);
    block_on(fixture.context.memory.devices.save(authorization)).unwrap();
    "raw-device-code".to_owned()
}

#[test]
fn answers_slow_down_for_a_last_poll_in_the_future() {
    let fixture = fixture();
    let device_code = save_raw(&fixture, |authorization| {
        authorization.last_polled = Some(start() + Duration::from_secs(60));
    });
    assert_eq!(code_of(fixture.poll(&device_code)).0, ErrorCode::SlowDown);
}

#[test]
fn answers_authorization_pending_for_a_record_with_a_user_but_no_approval() {
    let fixture = fixture();
    let device_code = save_raw(&fixture, |authorization| {
        authorization.user = Some(TestUser);
    });
    assert_eq!(
        code_of(fixture.poll(&device_code)).0,
        ErrorCode::AuthorizationPending
    );
}

#[test]
fn answers_expired_token_at_the_instant_of_expiry_and_spends_the_code() {
    let fixture = fixture();
    let device_code = fixture.approved(None);
    fixture.clock.advance(Duration::from_secs(1800));
    assert_eq!(
        code_of(fixture.poll(&device_code)),
        refused(ErrorCode::ExpiredToken, "device_code has expired")
    );
    assert!(fixture.stored(&device_code).is_none());
}

#[test]
fn issues_a_second_before_expiry() {
    let fixture = fixture();
    let device_code = fixture.approved(None);
    fixture.clock.advance(Duration::from_secs(1799));
    assert!(fixture.poll(&device_code).is_ok());
}

mod another_client {
    use super::*;

    #[test]
    fn refuses_a_live_code_and_leaves_it_untouched() {
        let fixture = fixture();
        let device_code = fixture.approved(None);
        let body = format!("grant_type={DEVICE_GRANT}&device_code={device_code}");
        assert_eq!(
            code_of(fixture.poll_as("other", &body, None)),
            refused(
                ErrorCode::InvalidGrant,
                "device_code was issued to another client"
            )
        );
        let stored = fixture.stored(&device_code).unwrap();
        assert!(stored.authorized && stored.last_polled.is_none());
        assert!(fixture.poll(&device_code).is_ok());
    }

    #[test]
    fn answers_invalid_grant_not_expired_token_and_keeps_an_expired_code() {
        let fixture = fixture();
        let device_code = fixture.approved(None);
        fixture.clock.advance(Duration::from_secs(3600));
        let body = format!("grant_type={DEVICE_GRANT}&device_code={device_code}");
        assert_eq!(
            code_of(fixture.poll_as("other", &body, None)).0,
            ErrorCode::InvalidGrant
        );
        assert!(fixture.stored(&device_code).is_some());
    }
}

mod scope_policy {
    use super::*;

    fn decide(fixture: &Fixture, decide: Decide) {
        *fixture.context.policy.decide.lock().unwrap() = decide;
    }

    #[test]
    fn asks_about_the_stored_scope_for_the_approving_user() {
        let fixture = fixture();
        fixture.poll(&fixture.approved(Some("read write"))).unwrap();
        assert_eq!(
            *fixture.context.policy.asked.lock().unwrap(),
            [(Some(TestUser), Some("read write".to_owned()))]
        );
    }

    #[test]
    fn issues_the_narrowed_or_an_equal_scope() {
        let fixture = fixture();
        decide(&fixture, Decide::Grant("read"));
        let issued = fixture.poll(&fixture.approved(Some("read write"))).unwrap();
        assert_eq!(issued.token().scope, Some(scope("read")));
        decide(&fixture, Decide::Grant("read write"));
        let issued = fixture.poll(&fixture.approved(Some("read write"))).unwrap();
        assert_eq!(issued.token().scope, Some(scope("read write")));
    }

    #[test]
    fn spends_the_approval_on_a_refusal_a_widened_scope_or_a_scope_the_approval_never_named() {
        for (requested, decision, description) in [
            (Some("read"), Decide::Reject, None),
            (
                Some("read"),
                Decide::Grant("read admin"),
                Some("accepted scope exceeds the approved scope"),
            ),
            (
                None,
                Decide::Grant("read"),
                Some("accepted scope exceeds the approved scope"),
            ),
        ] {
            let fixture = fixture();
            decide(&fixture, decision.clone());
            let device_code = fixture.approved(requested);
            let error = fixture.poll(&device_code).unwrap_err();
            assert_eq!(error.code(), ErrorCode::InvalidScope, "{decision:?}");
            if let Some(description) = description {
                assert_eq!(error.description(), Some(description));
            }
            assert!(fixture.stored(&device_code).is_none(), "{decision:?}");
        }
    }

    #[test]
    fn issues_an_empty_accepted_scope_for_an_approval_that_named_none() {
        let fixture = fixture();
        decide(&fixture, Decide::Grant(""));
        let issued = fixture.poll(&fixture.approved(None)).unwrap();
        assert!(
            issued
                .token()
                .scope
                .as_ref()
                .is_none_or(|scope| scope.to_string().is_empty())
        );
    }

    #[test]
    fn keeps_the_approval_claimable_and_records_the_poll_when_the_policy_fails() {
        let fixture = fixture();
        decide(&fixture, Decide::Fail);
        let device_code = fixture.approved(None);
        assert_eq!(
            code_of(fixture.poll(&device_code)),
            refused(ErrorCode::Server, "policy down")
        );
        assert!(fixture.stored(&device_code).is_some());
        decide(&fixture, Decide::Accept);
        assert_eq!(code_of(fixture.poll(&device_code)).0, ErrorCode::SlowDown);
        fixture.clock.advance(Duration::from_secs(10));
        assert!(fixture.poll(&device_code).is_ok());
    }
}

mod poll_records {
    use super::*;

    fn fault(fixture: &Fixture, fault: PollFault) {
        *fixture.context.devices.poll_fault.lock().unwrap() = Some(fault);
    }

    #[test]
    fn answers_invalid_grant_when_a_concurrent_poll_claims_the_code_while_the_poll_is_recorded() {
        for advance in [Duration::from_secs(5), Duration::from_secs(1)] {
            let fixture = fixture();
            let (device_code, _) = fixture.start("app", None);
            let _ = fixture.poll(&device_code);
            fixture.clock.advance(advance);
            fault(&fixture, PollFault::Claimed);
            assert_eq!(
                code_of(fixture.poll(&device_code)),
                refused(ErrorCode::InvalidGrant, "device_code already used"),
                "{advance:?}"
            );
        }
    }

    #[test]
    fn rethrows_the_write_failure_when_the_code_is_still_stored() {
        let fixture = fixture();
        let (device_code, _) = fixture.start("app", None);
        fault(&fixture, PollFault::Fail);
        assert_eq!(
            code_of(fixture.poll(&device_code)),
            refused(ErrorCode::Server, "write failed")
        );
    }

    #[test]
    fn surfaces_the_write_failure_not_the_rereads_when_the_store_is_down() {
        let fixture = fixture();
        let (device_code, _) = fixture.start("app", None);
        fault(&fixture, PollFault::Down);
        assert_eq!(
            code_of(fixture.poll(&device_code)),
            refused(ErrorCode::Server, "write failed")
        );
    }

    #[test]
    fn records_no_poll_on_the_approved_authorization_it_claims() {
        let fixture = fixture();
        fixture.poll(&fixture.approved(None)).unwrap();
        assert_eq!(fixture.context.devices.polls.load(Ordering::SeqCst), 0);
    }
}

mod exchange {
    use super::*;

    fn script(fixture: &Fixture, script: Script) {
        *fixture.context.store.script.lock().unwrap() = Some(script);
    }

    #[test]
    fn issues_one_token_to_one_of_two_polls_of_the_same_approved_code() {
        let fixture = fixture();
        let device_code = fixture.approved(None);
        let authorization = fixture.stored(&device_code).unwrap();
        fixture.poll(&device_code).unwrap();
        let replay = block_on(fixture.context.store.inner.exchange_device_code(
            &device_code,
            &authorization,
            IssuedToken::Access(Token::new("late", TestClient("app".to_owned()))),
        ))
        .unwrap();
        assert!(matches!(replay, CodeExchange::Claimed));
    }

    #[test]
    fn answers_invalid_grant_without_spending_anything_when_the_store_reports_the_code_claimed() {
        let fixture = fixture();
        let device_code = fixture.approved(None);
        script(&fixture, Script::Claimed);
        assert_eq!(
            code_of(fixture.poll(&device_code)),
            refused(ErrorCode::InvalidGrant, "device_code already used")
        );
        assert!(fixture.stored(&device_code).is_some());
    }

    #[test]
    fn spends_the_approval_when_no_token_can_be_generated() {
        let fixture = fixture();
        let device_code = fixture.approved(None);
        *fixture.context.fail_generate.lock().unwrap() = true;
        assert_eq!(
            code_of(fixture.poll(&device_code)),
            refused(ErrorCode::Server, "generator failed")
        );
        assert!(fixture.stored(&device_code).is_none());
    }

    #[test]
    fn still_answers_the_stores_refusal_when_spending_the_approval_fails() {
        let fixture = fixture();
        let device_code = fixture.approved(None);
        script(&fixture, Script::Refused(ErrorCode::InvalidGrant));
        *fixture.context.devices.fail_revoke.lock().unwrap() = true;
        assert_eq!(
            code_of(fixture.poll(&device_code)),
            refused(ErrorCode::InvalidGrant, "store refused")
        );
    }

    #[test]
    fn records_the_poll_when_the_exchange_fails_so_an_immediate_retry_is_told_to_slow_down() {
        let fixture = fixture();
        let device_code = fixture.approved(None);
        script(&fixture, Script::Fail(ErrorCode::TemporarilyUnavailable));
        assert_eq!(
            code_of(fixture.poll(&device_code)).0,
            ErrorCode::TemporarilyUnavailable
        );
        assert_eq!(code_of(fixture.poll(&device_code)).0, ErrorCode::SlowDown);
        fixture.clock.advance(Duration::from_secs(10));
        assert!(fixture.poll(&device_code).is_ok());
    }

    struct Row {
        outcome: String,
        consume: bool,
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
            let Some(rest) = trimmed.strip_prefix("device_code:") else {
                continue;
            };
            if only.as_deref().is_some_and(|only| only != "rust") {
                continue;
            }
            let mut row = Row {
                outcome: outcome.clone().unwrap(),
                consume: false,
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
            "replay_check" => assert_eq!(value, "false", "the device grant has no replay check"),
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
    fn follows_every_device_code_row() {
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
        for row in rows {
            let fixture = fixture();
            let device_code = fixture.approved(None);
            let script = script_of(&row.outcome);
            *fixture.context.store.script.lock().unwrap() = script;

            let outcome = fixture.poll(&device_code);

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
                    if row.outcome == "failed_other" {
                        assert!(!error.to_string().contains("connection reset"), "{name}");
                    }
                }
                (expected, outcome) => panic!("{name}: expected {expected:?}, got {outcome:?}"),
            }
            let claimable = fixture.stored(&device_code).is_some();
            let saved = row.error.is_none();
            assert_eq!(claimable, !row.consume && !saved, "{name}: claimable");
            if claimable && row.outcome != "claimed" {
                assert_eq!(
                    code_of(fixture.poll(&device_code)).0,
                    ErrorCode::SlowDown,
                    "{name}: a failed exchange counts as a poll"
                );
                fixture.clock.advance(Duration::from_secs(10));
                assert!(fixture.poll(&device_code).is_ok(), "{name}: retry");
            } else if claimable {
                assert!(fixture.poll(&device_code).is_ok(), "{name}: retry");
            }
        }
    }
}

mod endpoint {
    use super::*;

    type Server = AuthorizationServer<App, StaticResolver<MemoryContext<App>>>;

    fn server(verification_uri: Option<&str>, grant: bool) -> (Server, Arc<Now>) {
        let clock = Arc::new(Now(Mutex::new(start())));
        let mut context = MemoryContext::<App>::with_clock(Some(ISSUER), clock.clone());
        for id in ["app", "web"] {
            context
                .clients
                .add(TestClient(id.to_owned()), Some("secret"), None)
                .unwrap();
        }
        context.verification_uri = verification_uri.map(str::to_owned);
        let mut builder =
            AuthorizationServer::builder(StaticResolver::new(context)).clock(clock.clone());
        if grant {
            builder =
                builder.device_code(DeviceAuthorizationGrant::new().with_clock(clock.clone()));
        }
        (builder.build().unwrap(), clock)
    }

    fn request(client: &str, form: &str) -> Request {
        http::Request::builder()
            .method("POST")
            .uri(format!("{ISSUER}/device_authorization"))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(AUTHORIZATION, encode_basic_auth(client, "secret"))
            .body(Bytes::from(form.to_owned()))
            .unwrap()
    }

    fn json(response: &Response) -> Value {
        serde_json::from_slice(response.body()).unwrap()
    }

    fn token(server: &Server, device_code: &str) -> Response {
        block_on(
            server.handle_token_request(
                &http::Request::builder()
                    .method("POST")
                    .uri(format!("{ISSUER}/token"))
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(AUTHORIZATION, encode_basic_auth("app", "secret"))
                    .body(Bytes::from(format!(
                        "grant_type={DEVICE_GRANT}&device_code={device_code}"
                    )))
                    .unwrap(),
            ),
        )
    }

    #[test]
    fn answers_both_codes_the_verification_uri_and_the_interval_uncached() {
        let (server, _) = server(Some(VERIFY), true);
        let response =
            block_on(server.handle_device_authorization_request(&request("app", "scope=read")));
        assert_eq!(response.status(), StatusCode::OK, "{}", json(&response));
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
        assert_eq!(response.headers()[PRAGMA], "no-cache");
        let body = json(&response);
        assert_eq!(body["verification_uri"], VERIFY);
        assert_eq!(body["expires_in"], 1800);
        assert_eq!(body["interval"], 5);
        assert!(
            body["device_code"]
                .as_str()
                .is_some_and(|code| !code.is_empty())
        );
        assert!(
            body["user_code"]
                .as_str()
                .is_some_and(|code| !code.is_empty())
        );
        assert_eq!(
            json(&token(&server, body["device_code"].as_str().unwrap()))["error"],
            "authorization_pending"
        );
    }

    #[test]
    fn answers_server_error_without_a_verification_uri_or_the_grant() {
        for (verification_uri, grant) in [(None, true), (Some(VERIFY), false)] {
            let (server, _) = server(verification_uri, grant);
            let response =
                block_on(server.handle_device_authorization_request(&request("app", "")));
            assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        }
    }

    #[test]
    fn refuses_a_client_not_allowed_the_device_grant() {
        let (server, _) = server(Some(VERIFY), true);
        let response = block_on(server.handle_device_authorization_request(&request("web", "")));
        assert_eq!(json(&response)["error"], "unauthorized_client");
    }

    #[test]
    fn refuses_bad_client_credentials_with_a_basic_challenge() {
        let (server, _) = server(Some(VERIFY), true);
        let mut bad = request("app", "");
        bad.headers_mut().insert(
            AUTHORIZATION,
            encode_basic_auth("app", "wrong").parse().unwrap(),
        );
        let response = block_on(server.handle_device_authorization_request(&bad));
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(
            response
                .headers()
                .contains_key(http::header::WWW_AUTHENTICATE)
        );
    }

    #[test]
    fn refuses_a_repeated_scope_a_get_and_a_wrong_content_type() {
        let (server, _) = server(Some(VERIFY), true);
        let repeated = block_on(
            server.handle_device_authorization_request(&request("app", "scope=a&scope=b")),
        );
        assert_eq!(json(&repeated)["error"], "invalid_request");
        let mut get = request("app", "");
        *get.method_mut() = http::Method::GET;
        assert_eq!(
            json(&block_on(server.handle_device_authorization_request(&get)))["error"],
            "invalid_request"
        );
        let mut json_body = request("app", "{}");
        json_body
            .headers_mut()
            .insert(CONTENT_TYPE, "application/json".parse().unwrap());
        assert_eq!(
            json(&block_on(
                server.handle_device_authorization_request(&json_body)
            ))["error"],
            "invalid_request"
        );
    }

    #[test]
    fn advertises_the_device_endpoint_and_grant_type() {
        let (server, _) = server(Some(VERIFY), true);
        let metadata = server
            .metadata(&Arc::new(MemoryContext::<App>::new(Some(ISSUER))))
            .unwrap();
        assert_eq!(
            metadata.device_authorization_endpoint.as_deref(),
            Some("https://auth.example.com/device_authorization")
        );
        assert_eq!(
            metadata.grant_types_supported,
            Some(vec![DEVICE_GRANT.to_owned()])
        );
    }
}
