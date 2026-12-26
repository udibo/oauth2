//! The in-memory fixture the contract tests share.
#![allow(dead_code, unreachable_pub, reason = "each test file uses part of it")]
#![allow(clippy::unwrap_used, reason = "test fixture")]

use std::marker::PhantomData;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

pub mod yield_once;

use udibo_oauth2::OAuth2Types;
use udibo_oauth2::authorization::IssuedToken;
use udibo_oauth2::dpop::{DpopReplayStore, MemoryDpopReplayStore};
use udibo_oauth2::error::ServiceError;
use udibo_oauth2::models::GrantType;
use udibo_oauth2::models::{AuthorizationCode, DeviceAuthorization, RefreshToken};
use udibo_oauth2::models::{Client, Token};
use udibo_oauth2::services::{
    AuthorizationCodeService, ClientService, DefaultTokenPolicy, DeviceAuthorizationService,
    OpaqueTokenGenerator, TokenGenerator, TokenPolicy, TokenReader, UserService, async_trait,
};
use udibo_oauth2::services::{
    AuthorizationCodeTokenStore, CodeExchange, DeviceAuthorizationKey, DeviceCodeTokenStore,
    RefreshTokenStore, TokenStore, TokenTypeHint,
};
use udibo_oauth2_testing::contract::{
    AuthorizationCodeFixture, ClaimBarrier, ClaimFixture, ContractTokenStore,
    DeviceAuthorizationFixture, DpopReplayStoreFixture, Fixture, OpenStoreHandle, ServicesFixture,
    StoreHandle, TokenGeneratorFixture, TokenPolicyFixture, TokenReaderCase, TokenReaderFixture,
    TokenStoreFixture,
};
use udibo_oauth2_testing::{
    MemoryAuthorizationCodeService, MemoryClientService, MemoryDeviceAuthorizationService,
    MemoryTokenStore, MemoryUserService,
};

#[derive(Clone, Debug)]
pub struct TestClient {
    pub id: String,
    pub grants: Vec<GrantType>,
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
pub struct TestUser {
    pub id: String,
    pub username: String,
}

impl udibo_oauth2::models::User for TestUser {
    fn id(&self) -> std::borrow::Cow<'_, str> {
        std::borrow::Cow::Borrowed(&self.id)
    }

    fn username(&self) -> Option<std::borrow::Cow<'_, str>> {
        Some(std::borrow::Cow::Borrowed(&self.username))
    }
}

#[derive(Clone, Debug)]
pub struct App;

impl OAuth2Types for App {
    type Client = TestClient;
    type User = TestUser;
}

/// How [`Memory`] builds the token store under test from the in-memory one.
pub trait TokenShape: Send + Sync + Sized + 'static {
    /// The token store under test, and the barrier it awaits after its
    /// claims, if any.
    fn build(
        tokens: Arc<MemoryTokenStore<App>>,
        codes: Arc<MemoryAuthorizationCodeService<App>>,
        devices: Arc<MemoryDeviceAuthorizationService<App>>,
    ) -> (Arc<dyn ContractTokenStore<App>>, Option<ClaimBarrier>);

    /// Whether [`ClaimFixture::open_handle`] opens empty stores of its own,
    /// as a durable store that keeps writes in each connection would.
    fn forgets_across_handles() -> bool {
        false
    }
}

/// A handle onto [`Memory`]'s stores: the same stores, or empty ones.
pub struct MemoryHandle {
    tokens: Arc<dyn ContractTokenStore<App>>,
    codes: Arc<dyn AuthorizationCodeService<App>>,
    devices: Arc<dyn DeviceAuthorizationService<App>>,
}

#[async_trait]
impl StoreHandle<App> for MemoryHandle {
    fn token_store(&self) -> &dyn ContractTokenStore<App> {
        self.tokens.as_ref()
    }

    fn authorization_code_service(&self) -> Option<&dyn AuthorizationCodeService<App>> {
        Some(self.codes.as_ref())
    }

    fn device_authorization_service(&self) -> Option<&dyn DeviceAuthorizationService<App>> {
        Some(self.devices.as_ref())
    }
}

/// A store whose handles each open empty stores.
pub struct Forgetful;

impl TokenShape for Forgetful {
    fn build(
        tokens: Arc<MemoryTokenStore<App>>,
        _codes: Arc<MemoryAuthorizationCodeService<App>>,
        _devices: Arc<MemoryDeviceAuthorizationService<App>>,
    ) -> (Arc<dyn ContractTokenStore<App>>, Option<ClaimBarrier>) {
        (tokens, None)
    }

    fn forgets_across_handles() -> bool {
        true
    }
}

/// The in-memory token store as it is.
pub struct Plain;

impl TokenShape for Plain {
    fn build(
        tokens: Arc<MemoryTokenStore<App>>,
        _codes: Arc<MemoryAuthorizationCodeService<App>>,
        _devices: Arc<MemoryDeviceAuthorizationService<App>>,
    ) -> (Arc<dyn ContractTokenStore<App>>, Option<ClaimBarrier>) {
        (tokens, None)
    }
}

pub struct Memory<S: TokenShape = Plain> {
    pub users: Arc<MemoryUserService<App>>,
    pub clients: Arc<MemoryClientService<App>>,
    pub codes: Arc<MemoryAuthorizationCodeService<App>>,
    pub devices: Arc<MemoryDeviceAuthorizationService<App>>,
    pub code_service: Arc<dyn AuthorizationCodeService<App>>,
    pub device_service: Arc<dyn DeviceAuthorizationService<App>>,
    pub tokens: Arc<dyn ContractTokenStore<App>>,
    pub policy: DefaultTokenPolicy,
    pub barrier: Option<ClaimBarrier>,
    pub replay: MemoryDpopReplayStore,
    shape: PhantomData<S>,
}

#[async_trait]
impl<S: TokenShape> Fixture for Memory<S> {
    async fn new() -> Self {
        let users = Arc::new(MemoryUserService::new());
        let clients = Arc::new(MemoryClientService::new(users.clone()));
        let codes = Arc::new(MemoryAuthorizationCodeService::new(
            clients.clone(),
            users.clone(),
        ));
        let devices = Arc::new(MemoryDeviceAuthorizationService::new(
            clients.clone(),
            users.clone(),
        ));
        let (tokens, barrier) = S::build(
            Arc::new(
                MemoryTokenStore::new(clients.clone(), users.clone())
                    .with_authorization_code_service(codes.clone())
                    .with_device_authorization_service(devices.clone()),
            ),
            codes.clone(),
            devices.clone(),
        );
        Self {
            code_service: codes.clone(),
            device_service: devices.clone(),
            codes,
            devices,
            tokens,
            policy: DefaultTokenPolicy::new(),
            barrier,
            replay: MemoryDpopReplayStore::new(),
            shape: PhantomData,
            users,
            clients,
        }
    }
}

#[async_trait]
impl<S: TokenShape> ServicesFixture for Memory<S> {
    type Types = App;

    fn user_service(&self) -> &dyn UserService<App> {
        &*self.users
    }

    fn client_service(&self) -> &dyn ClientService<App> {
        &*self.clients
    }

    async fn add_user(&self, user: &TestUser, password: &str) {
        self.users.add(user.clone(), password).unwrap();
    }

    async fn add_client(
        &self,
        client: &TestClient,
        secret: Option<&str>,
        owner_user_id: Option<&str>,
    ) {
        self.clients
            .add(client.clone(), secret, owner_user_id)
            .unwrap();
    }

    fn make_user(&self, seq: u32) -> TestUser {
        TestUser {
            id: format!("u{seq}"),
            username: format!("user{seq}"),
        }
    }

    fn user_id(&self, user: &TestUser) -> String {
        user.id.clone()
    }

    fn username(&self, user: &TestUser) -> String {
        user.username.clone()
    }

    fn make_client(&self, seq: u32, grant: &str) -> TestClient {
        TestClient {
            id: format!("client-{seq}"),
            grants: vec![grant.parse::<GrantType>().unwrap()],
        }
    }
}

impl<S: TokenShape> AuthorizationCodeFixture for Memory<S> {
    fn authorization_code_service(&self) -> &dyn AuthorizationCodeService<App> {
        &*self.code_service
    }

    fn supported_resource(&self) -> Option<String> {
        Some("https://api.example.com/".to_owned())
    }
    fn supports_dpop_jkt(&self) -> bool {
        true
    }

    fn supports_actor(&self) -> bool {
        true
    }
}

impl<S: TokenShape> DeviceAuthorizationFixture for Memory<S> {
    fn device_authorization_service(&self) -> &dyn DeviceAuthorizationService<App> {
        &*self.device_service
    }
}

impl<S: TokenShape> TokenStoreFixture for Memory<S> {
    fn token_store(&self) -> &dyn ContractTokenStore<App> {
        &*self.tokens
    }

    fn supported_resource(&self) -> Option<String> {
        Some("https://api.example.com/".to_owned())
    }

    fn supported_refresh_resource(&self) -> Option<String> {
        Some("https://api.example.com/".to_owned())
    }
}

impl<S: TokenShape> ClaimFixture for Memory<S> {
    fn claim_barrier(&self) -> Option<&ClaimBarrier> {
        self.barrier.as_ref()
    }

    fn open_handle(&self) -> OpenStoreHandle<'_, App> {
        Box::pin(async move {
            let handle: Box<dyn StoreHandle<App>> = if S::forgets_across_handles() {
                let empty = Memory::<Plain>::new().await;
                Box::new(MemoryHandle {
                    tokens: empty.tokens,
                    codes: empty.code_service,
                    devices: empty.device_service,
                })
            } else {
                Box::new(MemoryHandle {
                    tokens: self.tokens.clone(),
                    codes: self.code_service.clone(),
                    devices: self.device_service.clone(),
                })
            };
            Some(handle)
        })
    }
}

impl<S: TokenShape> TokenPolicyFixture for Memory<S> {
    type Types = App;

    fn token_policy(&self) -> &dyn TokenPolicy<App> {
        &self.policy
    }

    fn make_user(&self) -> TestUser {
        ServicesFixture::make_user(self, 1)
    }

    fn make_client(&self) -> TestClient {
        ServicesFixture::make_client(self, 1, "authorization_code")
    }
}

impl<S: TokenShape> DpopReplayStoreFixture for Memory<S> {
    fn replay_store(&self) -> &dyn DpopReplayStore {
        &self.replay
    }
}

#[async_trait]
impl<S: TokenShape> TokenReaderFixture for Memory<S> {
    type Types = App;

    fn token_reader(&self) -> &dyn TokenReader<App> {
        &*self.tokens
    }

    async fn setup(&self) -> TokenReaderCase {
        let user = ServicesFixture::make_user(self, 1);
        let client = ServicesFixture::make_client(self, 1, "authorization_code");
        ServicesFixture::add_user(self, &user, "pw").await;
        ServicesFixture::add_client(self, &client, None, None).await;
        let expires_at = SystemTime::now() + Duration::from_secs(60);
        let mut token = Token::new("valid-access-token", client.clone());
        token.user = Some(user.clone());
        token.scope = Some("read".parse().unwrap());
        token.access_token_expires_at = Some(expires_at);
        self.tokens.save(token).await.unwrap();
        let mut case = TokenReaderCase::new("valid-access-token", client.id);
        case.user_id = Some(user.id);
        case.scope = Some("read".to_owned());
        case.expires_at = Some(expires_at);
        case.invalid_access_tokens = vec!["unknown".to_owned(), String::new()];
        case
    }

    fn user_id(&self, user: &TestUser) -> String {
        user.id.clone()
    }
}

impl<S: TokenShape> TokenGeneratorFixture for Memory<S> {
    type Types = App;

    fn token_generator(&self) -> &dyn TokenGenerator<App> {
        &OpaqueTokenGenerator
    }

    fn make_user(&self) -> TestUser {
        ServicesFixture::make_user(self, 1)
    }

    fn make_client(&self) -> TestClient {
        ServicesFixture::make_client(self, 1, "authorization_code")
    }
}

/// Pending once, so other futures on the executor run before it resumes.
struct YieldNow(bool);

impl std::future::Future for YieldNow {
    type Output = ();

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        if self.0 {
            return std::task::Poll::Ready(());
        }
        self.0 = true;
        context.waker().wake_by_ref();
        std::task::Poll::Pending
    }
}

/// A token store whose exchanges and rotation read, yield, then write, with
/// no lock: racing calls on several handles all win.
pub struct Racy;

impl TokenShape for Racy {
    fn build(
        tokens: Arc<MemoryTokenStore<App>>,
        codes: Arc<MemoryAuthorizationCodeService<App>>,
        devices: Arc<MemoryDeviceAuthorizationService<App>>,
    ) -> (Arc<dyn ContractTokenStore<App>>, Option<ClaimBarrier>) {
        (
            Arc::new(RacyTokens {
                inner: tokens,
                codes,
                devices,
            }),
            None,
        )
    }
}

pub struct RacyTokens {
    inner: Arc<MemoryTokenStore<App>>,
    codes: Arc<MemoryAuthorizationCodeService<App>>,
    devices: Arc<MemoryDeviceAuthorizationService<App>>,
}

impl RacyTokens {
    async fn issue(&self, token: IssuedToken<App>) -> Result<CodeExchange<App>, ServiceError> {
        let saved = match token {
            IssuedToken::Access(token) => IssuedToken::Access(self.inner.save(token).await?),
            IssuedToken::WithRefresh(token) => {
                IssuedToken::WithRefresh(self.inner.save_refresh_token(token).await?)
            }
        };
        Ok(CodeExchange::Exchanged(saved))
    }
}

#[async_trait]
impl TokenReader<App> for RacyTokens {
    async fn get_token(&self, access_token: &str) -> Result<Option<Token<App>>, ServiceError> {
        self.inner.get_token(access_token).await
    }
}

#[async_trait]
impl TokenStore<App> for RacyTokens {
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
impl AuthorizationCodeTokenStore<App> for RacyTokens {
    async fn exchange_code(
        &self,
        code: &str,
        _authorization_code: &AuthorizationCode<App>,
        token: IssuedToken<App>,
    ) -> Result<CodeExchange<App>, ServiceError> {
        if self.codes.get(code).await?.is_none() {
            return Ok(CodeExchange::Claimed);
        }
        YieldNow(false).await;
        self.codes.revoke(code).await?;
        self.issue(token).await
    }

    async fn revoke_code(
        &self,
        code: &str,
        client: Option<&TestClient>,
        code_verifier_hash: Option<&str>,
    ) -> Result<bool, ServiceError> {
        self.inner
            .revoke_code(code, client, code_verifier_hash)
            .await
    }
}

#[async_trait]
impl DeviceCodeTokenStore<App> for RacyTokens {
    async fn exchange_device_code(
        &self,
        device_code: &str,
        _authorization: &DeviceAuthorization<App>,
        token: IssuedToken<App>,
    ) -> Result<CodeExchange<App>, ServiceError> {
        let Some(found) = self.devices.get_by_device_code(device_code).await? else {
            return Ok(CodeExchange::Claimed);
        };
        YieldNow(false).await;
        self.devices
            .revoke(DeviceAuthorizationKey::of(&found))
            .await?;
        self.issue(token).await
    }
}

#[async_trait]
impl RefreshTokenStore<App> for RacyTokens {
    async fn rotate(
        &self,
        current: &RefreshToken<App>,
        next: RefreshToken<App>,
    ) -> Result<Option<RefreshToken<App>>, ServiceError> {
        let refresh = current.refresh_token.expose_secret();
        if self.inner.get_refresh_token(refresh).await?.is_none() {
            return Ok(None);
        }
        YieldNow(false).await;
        self.inner
            .revoke(refresh, TokenTypeHint::RefreshToken)
            .await?;
        Ok(Some(self.inner.save_refresh_token(next).await?))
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
