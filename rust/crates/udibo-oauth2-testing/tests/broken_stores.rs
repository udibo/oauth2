//! The race cases fail stores that read then delete in two steps.

mod common;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use common::{App, Memory};
use udibo_oauth2::authorization::IssuedToken;
use udibo_oauth2::error::ServiceError;
use udibo_oauth2::models::{AuthorizationCode, DeviceAuthorization, RefreshToken, Token};
use udibo_oauth2::scope::BasicScope;
use udibo_oauth2::services::{
    AuthorizationCodeService, AuthorizationCodeTokenStore, CodeExchange, DeviceAuthorizationKey,
    DeviceAuthorizationService, DeviceCodeTokenStore, RefreshTokenStore, TokenReader, TokenStore,
    TokenTypeHint, async_trait,
};
use udibo_oauth2_testing::contract::{
    ContractTokenStore, Fixture, authorization_code, block_on, device_authorization, token_store,
};

struct ReadThenDelete<S: ?Sized>(Arc<S>);

#[async_trait]
impl<S: AuthorizationCodeService<App> + ?Sized> AuthorizationCodeService<App>
    for ReadThenDelete<S>
{
    async fn get(&self, code: &str) -> Result<Option<AuthorizationCode<App>>, ServiceError> {
        self.0.get(code).await
    }

    async fn save(
        &self,
        code: AuthorizationCode<App>,
    ) -> Result<AuthorizationCode<App>, ServiceError> {
        self.0.save(code).await
    }

    async fn revoke(&self, code: &str) -> Result<bool, ServiceError> {
        let live = self.0.get(code).await?.is_some();
        yield_once().await;
        self.0.revoke(code).await?;
        Ok(live)
    }
}

#[async_trait]
impl<S: DeviceAuthorizationService<App> + ?Sized> DeviceAuthorizationService<App>
    for ReadThenDelete<S>
{
    fn lifetime(&self) -> Duration {
        self.0.lifetime()
    }

    fn interval(&self) -> Duration {
        self.0.interval()
    }

    async fn generate_device_code(
        &self,
        client: &common::TestClient,
        scope: Option<&BasicScope>,
    ) -> Result<String, ServiceError> {
        self.0.generate_device_code(client, scope).await
    }

    async fn generate_user_code(
        &self,
        client: &common::TestClient,
        scope: Option<&BasicScope>,
    ) -> Result<String, ServiceError> {
        self.0.generate_user_code(client, scope).await
    }

    async fn expires_at(
        &self,
        client: &common::TestClient,
        scope: Option<&BasicScope>,
    ) -> Result<SystemTime, ServiceError> {
        self.0.expires_at(client, scope).await
    }

    async fn save(
        &self,
        authorization: DeviceAuthorization<App>,
    ) -> Result<DeviceAuthorization<App>, ServiceError> {
        self.0.save(authorization).await
    }

    async fn get_by_device_code(
        &self,
        code: &str,
    ) -> Result<Option<DeviceAuthorization<App>>, ServiceError> {
        self.0.get_by_device_code(code).await
    }

    async fn get_by_user_code(
        &self,
        code: &str,
    ) -> Result<Option<DeviceAuthorization<App>>, ServiceError> {
        self.0.get_by_user_code(code).await
    }

    async fn approve(
        &self,
        key: DeviceAuthorizationKey<'_>,
        user: common::TestUser,
        scope: Option<BasicScope>,
    ) -> Result<DeviceAuthorization<App>, ServiceError> {
        self.0.approve(key, user, scope).await
    }

    async fn deny(
        &self,
        key: DeviceAuthorizationKey<'_>,
    ) -> Result<DeviceAuthorization<App>, ServiceError> {
        self.0.deny(key).await
    }

    async fn update_last_polled(
        &self,
        key: DeviceAuthorizationKey<'_>,
        interval: Duration,
    ) -> Result<DeviceAuthorization<App>, ServiceError> {
        self.0.update_last_polled(key, interval).await
    }

    async fn revoke(&self, key: DeviceAuthorizationKey<'_>) -> Result<bool, ServiceError> {
        let live = match key {
            DeviceAuthorizationKey::DeviceCode(code) => self.0.get_by_device_code(code).await?,
            DeviceAuthorizationKey::UserCode(code) => self.0.get_by_user_code(code).await?,
        }
        .is_some();
        yield_once().await;
        self.0.revoke(key).await?;
        Ok(live)
    }
}

#[async_trait]
impl<S: ContractTokenStore<App> + ?Sized> TokenReader<App> for ReadThenDelete<S> {
    async fn get_token(&self, access_token: &str) -> Result<Option<Token<App>>, ServiceError> {
        self.0.get_token(access_token).await
    }
}

#[async_trait]
impl<S: ContractTokenStore<App> + ?Sized> TokenStore<App> for ReadThenDelete<S> {
    async fn get_refresh_token(
        &self,
        refresh_token: &str,
    ) -> Result<Option<RefreshToken<App>>, ServiceError> {
        self.0.get_refresh_token(refresh_token).await
    }

    async fn save(&self, token: Token<App>) -> Result<Token<App>, ServiceError> {
        self.0.save(token).await
    }

    async fn save_refresh_token(
        &self,
        token: RefreshToken<App>,
    ) -> Result<RefreshToken<App>, ServiceError> {
        self.0.save_refresh_token(token).await
    }

    async fn revoke(&self, value: &str, token_type: TokenTypeHint) -> Result<bool, ServiceError> {
        let live = match token_type {
            TokenTypeHint::AccessToken => self.0.get_token(value).await?.is_some(),
            TokenTypeHint::RefreshToken => self.0.get_refresh_token(value).await?.is_some(),
        };
        yield_once().await;
        self.0.revoke(value, token_type).await?;
        Ok(live)
    }

    async fn get_revoked_refresh_token(
        &self,
        refresh_token: &str,
    ) -> Result<Option<RefreshToken<App>>, ServiceError> {
        self.0.get_revoked_refresh_token(refresh_token).await
    }

    async fn revoke_family(&self, family_id: &str) -> Result<bool, ServiceError> {
        self.0.revoke_family(family_id).await
    }

    async fn revoke_by_user(&self, user_id: &str) -> Result<bool, ServiceError> {
        self.0.revoke_by_user(user_id).await
    }
}

#[async_trait]
impl<S: ContractTokenStore<App> + ?Sized> AuthorizationCodeTokenStore<App> for ReadThenDelete<S> {
    async fn exchange_code(
        &self,
        code: &str,
        authorization_code: &AuthorizationCode<App>,
        token: IssuedToken<App>,
    ) -> Result<CodeExchange<App>, ServiceError> {
        self.0.exchange_code(code, authorization_code, token).await
    }

    async fn revoke_code(
        &self,
        code: &str,
        client: Option<&common::TestClient>,
        code_verifier_hash: Option<&str>,
    ) -> Result<bool, ServiceError> {
        self.0.revoke_code(code, client, code_verifier_hash).await
    }
}

#[async_trait]
impl<S: ContractTokenStore<App> + ?Sized> DeviceCodeTokenStore<App> for ReadThenDelete<S> {
    async fn exchange_device_code(
        &self,
        device_code: &str,
        authorization: &DeviceAuthorization<App>,
        token: IssuedToken<App>,
    ) -> Result<CodeExchange<App>, ServiceError> {
        self.0
            .exchange_device_code(device_code, authorization, token)
            .await
    }
}

#[async_trait]
impl<S: ContractTokenStore<App> + ?Sized> RefreshTokenStore<App> for ReadThenDelete<S> {
    async fn rotate(
        &self,
        current: &RefreshToken<App>,
        next: RefreshToken<App>,
    ) -> Result<Option<RefreshToken<App>>, ServiceError> {
        self.0.rotate(current, next).await
    }

    async fn has_live_refresh_token(&self, family_id: &str) -> Result<bool, ServiceError> {
        self.0.has_live_refresh_token(family_id).await
    }

    async fn is_within_replay_grace(
        &self,
        tombstone: &RefreshToken<App>,
        grace: Duration,
    ) -> Result<bool, ServiceError> {
        self.0.is_within_replay_grace(tombstone, grace).await
    }
}

async fn yield_once() {
    let mut yielded = false;
    std::future::poll_fn(|cx| {
        if yielded {
            std::task::Poll::Ready(())
        } else {
            yielded = true;
            cx.waker().wake_by_ref();
            std::task::Poll::Pending
        }
    })
    .await;
}

async fn broken() -> Memory {
    let mut fixture = Memory::new().await;
    fixture.code_service = Arc::new(ReadThenDelete(fixture.code_service));
    fixture.device_service = Arc::new(ReadThenDelete(fixture.device_service));
    fixture.tokens = Arc::new(ReadThenDelete(fixture.tokens));
    fixture
}

fn fails(case: impl std::future::Future<Output = ()>) -> bool {
    catch_unwind(AssertUnwindSafe(|| block_on(case))).is_err()
}

#[test]
fn authorization_code_race_catches_a_read_then_delete_revoke() {
    assert!(fails(async {
        authorization_code::revoke_claims_saved_code_exactly(&broken().await).await;
    }));
}

#[test]
fn device_race_catches_a_read_then_delete_revoke() {
    assert!(fails(async {
        device_authorization::revoke_answers_true_exactly_n(&broken().await).await;
    }));
}

#[test]
fn token_race_catches_a_read_then_delete_revoke() {
    assert!(fails(async {
        token_store::revoke_claims_saved_refresh_token_exactly(&broken().await).await;
    }));
}

#[test]
fn the_same_cases_pass_against_the_atomic_stores() {
    assert!(!fails(async {
        authorization_code::revoke_claims_saved_code_exactly(&<Memory>::new().await).await;
        device_authorization::revoke_answers_true_exactly_n(&<Memory>::new().await).await;
        token_store::revoke_claims_saved_refresh_token_exactly(&<Memory>::new().await).await;
    }));
}
