//! Points where the example's tests pause a request to interleave a
//! password reset with it, the way the TypeScript example's tests spy on
//! its stores. With no hook set, every point returns at once. An
//! application has no use for this module.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use udibo_oauth2::authorization::IssuedToken;
use udibo_oauth2::error::{OAuth2Error, ServiceError};
use udibo_oauth2::models::{AuthorizationCode, DeviceAuthorization, RefreshToken, Token};
use udibo_oauth2::secret::SecretString;
use udibo_oauth2::services::{
    AccessTokenRequest, AuthorizationCodeTokenStore, CodeExchange, DeviceCodeTokenStore,
    RefreshTokenRequest, RefreshTokenStore, TokenGenerator, TokenReader, TokenStore, TokenTypeHint,
};
use udibo_oauth2_testing::MemoryTokenStore;

use crate::server::Demo;

/// Where a request is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Point {
    /// An exchange minted this access token and has not claimed its code or
    /// device approval yet.
    MintedAccessToken(String),
    /// An authorize request is about to save its code.
    SavingCode,
    /// The device page is about to approve a code for the IDP session
    /// given, if any.
    ApprovingDevice(Option<String>),
    /// The device store approved a code and has not bound it to the
    /// approving IDP session yet.
    ApprovedDevice,
    /// A password reset is about to revoke the user's unexchanged codes.
    RevokingCodes,
    /// A password reset is about to revoke the user's unexchanged device
    /// approvals.
    RevokingDevices,
    /// A device exchange claimed its approval and saved its token.
    ExchangedDeviceCode,
    /// A refresh request read this refresh token's record.
    ReadRefreshToken(String),
}

/// What a test runs at each point.
pub type Hook = Arc<dyn Fn(Point) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// The hook, if a test set one.
#[derive(Default)]
pub struct Seams {
    hook: Mutex<Option<Hook>>,
}

impl Seams {
    /// Runs `hook` at every point from now on.
    pub fn set(&self, hook: Hook) {
        *self.hook.lock().unwrap_or_else(PoisonError::into_inner) = Some(hook);
    }

    /// Stops running the hook.
    pub fn clear(&self) {
        *self.hook.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    pub(crate) async fn reach(&self, point: Point) {
        let hook = self
            .hook
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(hook) = hook {
            hook(point).await;
        }
    }
}

/// The token store the servers use: the in-memory store, with seams.
pub struct SeamTokenStore {
    inner: Arc<MemoryTokenStore<Demo>>,
    seams: Arc<Seams>,
}

impl SeamTokenStore {
    /// Wraps `inner`.
    pub fn new(inner: Arc<MemoryTokenStore<Demo>>, seams: Arc<Seams>) -> Self {
        Self { inner, seams }
    }
}

#[async_trait]
impl TokenReader<Demo> for SeamTokenStore {
    async fn get_token(&self, access_token: &str) -> Result<Option<Token<Demo>>, ServiceError> {
        self.inner.get_token(access_token).await
    }
}

#[async_trait]
impl TokenStore<Demo> for SeamTokenStore {
    async fn get_refresh_token(
        &self,
        refresh_token: &str,
    ) -> Result<Option<RefreshToken<Demo>>, ServiceError> {
        let record = self.inner.get_refresh_token(refresh_token).await?;
        self.seams
            .reach(Point::ReadRefreshToken(refresh_token.to_owned()))
            .await;
        Ok(record)
    }

    async fn save(&self, token: Token<Demo>) -> Result<Token<Demo>, ServiceError> {
        self.inner.save(token).await
    }

    async fn save_refresh_token(
        &self,
        token: RefreshToken<Demo>,
    ) -> Result<RefreshToken<Demo>, ServiceError> {
        self.inner.save_refresh_token(token).await
    }

    async fn revoke(&self, value: &str, token_type: TokenTypeHint) -> Result<bool, ServiceError> {
        self.inner.revoke(value, token_type).await
    }

    async fn get_revoked_refresh_token(
        &self,
        refresh_token: &str,
    ) -> Result<Option<RefreshToken<Demo>>, ServiceError> {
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
impl AuthorizationCodeTokenStore<Demo> for SeamTokenStore {
    async fn exchange_code(
        &self,
        code: &str,
        authorization_code: &AuthorizationCode<Demo>,
        token: IssuedToken<Demo>,
    ) -> Result<CodeExchange<Demo>, ServiceError> {
        self.inner
            .exchange_code(code, authorization_code, token)
            .await
    }

    async fn revoke_code(
        &self,
        code: &str,
        client: Option<&crate::server::DemoClient>,
        code_verifier_hash: Option<&str>,
    ) -> Result<bool, ServiceError> {
        self.inner
            .revoke_code(code, client, code_verifier_hash)
            .await
    }
}

#[async_trait]
impl DeviceCodeTokenStore<Demo> for SeamTokenStore {
    async fn exchange_device_code(
        &self,
        device_code: &str,
        authorization: &DeviceAuthorization<Demo>,
        token: IssuedToken<Demo>,
    ) -> Result<CodeExchange<Demo>, ServiceError> {
        let exchange = self
            .inner
            .exchange_device_code(device_code, authorization, token)
            .await?;
        self.seams.reach(Point::ExchangedDeviceCode).await;
        Ok(exchange)
    }
}

#[async_trait]
impl RefreshTokenStore<Demo> for SeamTokenStore {
    async fn rotate(
        &self,
        current: &RefreshToken<Demo>,
        next: RefreshToken<Demo>,
    ) -> Result<Option<RefreshToken<Demo>>, ServiceError> {
        self.inner.rotate(current, next).await
    }

    async fn has_live_refresh_token(&self, family_id: &str) -> Result<bool, ServiceError> {
        self.inner.has_live_refresh_token(family_id).await
    }

    async fn is_within_replay_grace(
        &self,
        tombstone: &RefreshToken<Demo>,
        grace: Duration,
    ) -> Result<bool, ServiceError> {
        self.inner.is_within_replay_grace(tombstone, grace).await
    }
}

/// A token generator that reaches [`Point::MintedAccessToken`] after each
/// access token it mints.
pub struct SeamGenerator {
    inner: Arc<dyn TokenGenerator<Demo>>,
    seams: Arc<Seams>,
}

impl SeamGenerator {
    /// Wraps `inner`.
    pub fn new(inner: Arc<dyn TokenGenerator<Demo>>, seams: Arc<Seams>) -> Self {
        Self { inner, seams }
    }
}

#[async_trait]
impl TokenGenerator<Demo> for SeamGenerator {
    async fn generate_access_token(
        &self,
        request: &AccessTokenRequest<'_, Demo>,
    ) -> Result<SecretString, OAuth2Error> {
        let token = self.inner.generate_access_token(request).await?;
        self.seams
            .reach(Point::MintedAccessToken(token.expose_secret().to_owned()))
            .await;
        Ok(token)
    }

    async fn generate_refresh_token(
        &self,
        request: &RefreshTokenRequest<'_, Demo>,
    ) -> Result<SecretString, OAuth2Error> {
        self.inner.generate_refresh_token(request).await
    }
}
