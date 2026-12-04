//! The race cases fail stores that read then delete in two steps.

mod common;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::{Duration, SystemTime};

use common::{App, Memory};
use udibo_oauth2::error::OAuth2Error;
use udibo_oauth2::models::{AuthorizationCode, DeviceAuthorization};
use udibo_oauth2::scope::BasicScope;
use udibo_oauth2::services::{
    AuthorizationCodeRef, AuthorizationCodeService, DeviceAuthorizationRef,
    DeviceAuthorizationService, async_trait,
};
use udibo_oauth2_testing::contract::{
    ServicesFixture, authorization_code, block_on, device_authorization,
};

struct ReadThenDelete<S: ?Sized>(Box<S>);

#[async_trait]
impl<S: AuthorizationCodeService<App> + ?Sized> AuthorizationCodeService<App>
    for ReadThenDelete<S>
{
    async fn get(&self, code: &str) -> Result<Option<AuthorizationCode<App>>, OAuth2Error> {
        self.0.get(code).await
    }

    async fn save(
        &self,
        code: AuthorizationCode<App>,
    ) -> Result<AuthorizationCode<App>, OAuth2Error> {
        self.0.save(code).await
    }

    async fn revoke(&self, code: AuthorizationCodeRef<'_, App>) -> Result<bool, OAuth2Error> {
        let live = self.0.get(code.code()).await?.is_some();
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
    ) -> Result<String, OAuth2Error> {
        self.0.generate_device_code(client, scope).await
    }

    async fn generate_user_code(
        &self,
        client: &common::TestClient,
        scope: Option<&BasicScope>,
    ) -> Result<String, OAuth2Error> {
        self.0.generate_user_code(client, scope).await
    }

    async fn expires_at(
        &self,
        client: &common::TestClient,
        scope: Option<&BasicScope>,
    ) -> Result<SystemTime, OAuth2Error> {
        self.0.expires_at(client, scope).await
    }

    async fn save(
        &self,
        authorization: DeviceAuthorization<App>,
    ) -> Result<DeviceAuthorization<App>, OAuth2Error> {
        self.0.save(authorization).await
    }

    async fn get_by_device_code(
        &self,
        code: &str,
    ) -> Result<Option<DeviceAuthorization<App>>, OAuth2Error> {
        self.0.get_by_device_code(code).await
    }

    async fn get_by_user_code(
        &self,
        code: &str,
    ) -> Result<Option<DeviceAuthorization<App>>, OAuth2Error> {
        self.0.get_by_user_code(code).await
    }

    async fn approve(
        &self,
        authorization: &DeviceAuthorization<App>,
        user: common::TestUser,
        scope: Option<BasicScope>,
    ) -> Result<DeviceAuthorization<App>, OAuth2Error> {
        self.0.approve(authorization, user, scope).await
    }

    async fn deny(
        &self,
        authorization: &DeviceAuthorization<App>,
    ) -> Result<DeviceAuthorization<App>, OAuth2Error> {
        self.0.deny(authorization).await
    }

    async fn update_last_polled(
        &self,
        authorization: &DeviceAuthorization<App>,
    ) -> Result<DeviceAuthorization<App>, OAuth2Error> {
        self.0.update_last_polled(authorization).await
    }

    async fn revoke(
        &self,
        authorization: DeviceAuthorizationRef<'_, App>,
    ) -> Result<bool, OAuth2Error> {
        let live = match authorization {
            DeviceAuthorizationRef::DeviceCode(code) => {
                self.0.get_by_device_code(code).await?.is_some()
            }
            DeviceAuthorizationRef::Record(record) if !record.device_code.is_empty() => self
                .0
                .get_by_device_code(record.device_code.expose_secret())
                .await?
                .is_some(),
            DeviceAuthorizationRef::Record(record) => self
                .0
                .get_by_user_code(record.user_code.expose_secret())
                .await?
                .is_some(),
        };
        yield_once().await;
        self.0.revoke(authorization).await?;
        Ok(live)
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
    fixture.codes = Box::new(ReadThenDelete(fixture.codes));
    fixture.devices = Box::new(ReadThenDelete(fixture.devices));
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
fn the_same_cases_pass_against_the_atomic_stores() {
    assert!(!fails(async {
        authorization_code::revoke_claims_saved_code_exactly(&Memory::new().await).await;
        device_authorization::revoke_answers_true_exactly_n(&Memory::new().await).await;
    }));
}
