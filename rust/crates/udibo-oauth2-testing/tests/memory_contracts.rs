//! Every contract suite against the in-memory stores.

mod common;

use common::Memory;
use udibo_oauth2_testing::contract::{
    run_authorization_code_service_contract_tests, run_client_service_contract_tests,
    run_code_exchange_contract_tests, run_device_authorization_service_contract_tests,
    run_device_code_exchange_contract_tests, run_dpop_replay_store_contract_tests,
    run_dpop_token_storage_contract_tests, run_token_exchange_contract_tests,
    run_token_generator_contract_tests, run_token_policy_contract_tests,
    run_token_reader_contract_tests, run_token_rotation_contract_tests,
    run_token_store_contract_tests, run_user_service_contract_tests,
};

run_user_service_contract_tests!(Memory);
run_client_service_contract_tests!(Memory);
run_authorization_code_service_contract_tests!(Memory);
run_device_authorization_service_contract_tests!(Memory);
run_token_store_contract_tests!(Memory);
run_token_policy_contract_tests!(Memory);
run_token_generator_contract_tests!(Memory);
run_dpop_token_storage_contract_tests!(Memory);
run_token_exchange_contract_tests!(Memory);
run_code_exchange_contract_tests!(Memory);
run_device_code_exchange_contract_tests!(Memory);
run_token_rotation_contract_tests!(Memory);
run_token_reader_contract_tests!(Memory);
run_dpop_replay_store_contract_tests!(Memory);

/// The attribute form type-checks each case as an `async fn` under the
/// attribute; `allow(dead_code)` compiles them without running them.
mod attribute_form {
    use super::*;

    run_user_service_contract_tests!(Memory, allow(dead_code));
    run_client_service_contract_tests!(Memory, allow(dead_code));
    run_authorization_code_service_contract_tests!(Memory, allow(dead_code));
    run_device_authorization_service_contract_tests!(Memory, allow(dead_code));
    run_token_store_contract_tests!(Memory, allow(dead_code));
    run_token_policy_contract_tests!(Memory, allow(dead_code));
    run_token_generator_contract_tests!(Memory, allow(dead_code));
    run_dpop_token_storage_contract_tests!(Memory, allow(dead_code));
    run_token_exchange_contract_tests!(Memory, allow(dead_code));
    run_code_exchange_contract_tests!(Memory, allow(dead_code));
    run_device_code_exchange_contract_tests!(Memory, allow(dead_code));
    run_token_rotation_contract_tests!(Memory, allow(dead_code));
    run_token_reader_contract_tests!(Memory, allow(dead_code));
    run_dpop_replay_store_contract_tests!(Memory, allow(dead_code));
}

/// The memory store saves the refresh token an exchange carries, so the
/// refresh grant can rotate it.
mod exchange_with_refresh {
    use std::time::{Duration, SystemTime};

    use udibo_oauth2::authorization::IssuedToken;
    use udibo_oauth2::crypto::random_token;
    use udibo_oauth2::models::{AuthorizationCode, DeviceAuthorization, RefreshToken, Token};
    use udibo_oauth2::services::CodeExchange;
    use udibo_oauth2_testing::contract::{
        AuthorizationCodeFixture, DeviceAuthorizationFixture, Fixture as _, ServicesFixture,
        TokenStoreFixture,
    };

    use super::*;

    #[test]
    fn saves_the_refresh_token_an_exchange_carries() {
        futures_executor::block_on(async {
            let fixture = <Memory>::new().await;
            let user = fixture.make_user(1);
            let client = fixture.make_client(1, "authorization_code");
            fixture.add_user(&user, "pw").await;
            fixture.add_client(&client, None, None).await;
            let expires_at = SystemTime::now() + Duration::from_secs(60);
            let code =
                AuthorizationCode::new(random_token(16), expires_at, client.clone(), user.clone());
            fixture
                .authorization_code_service()
                .save(code.clone())
                .await
                .unwrap();
            let mut token = Token::new(random_token(16), client);
            token.user = Some(user);
            token.access_token_expires_at = Some(expires_at);
            let refresh_value = random_token(16);
            let refresh = RefreshToken::new(token, refresh_value.clone());

            let exchange = fixture
                .token_store()
                .exchange_code(
                    code.code.expose_secret(),
                    &code,
                    IssuedToken::WithRefresh(refresh),
                )
                .await
                .unwrap();

            assert!(
                matches!(
                    &exchange,
                    CodeExchange::Exchanged(IssuedToken::WithRefresh(_))
                ),
                "{exchange:?}"
            );
            assert!(
                fixture
                    .token_store()
                    .get_refresh_token(&refresh_value)
                    .await
                    .unwrap()
                    .is_some(),
                "the refresh token the exchange carried must be saved"
            );
            assert!(
                fixture
                    .token_store()
                    .revoke_code(code.code.expose_secret(), None, None)
                    .await
                    .unwrap()
            );
            assert!(
                fixture
                    .token_store()
                    .get_refresh_token(&refresh_value)
                    .await
                    .unwrap()
                    .is_none(),
                "revoke_code must revoke the refresh token issued from the code"
            );
        });
    }

    #[test]
    fn saves_the_refresh_token_a_device_exchange_carries() {
        futures_executor::block_on(async {
            let fixture = <Memory>::new().await;
            let user = fixture.make_user(1);
            let client = fixture.make_client(1, "urn:ietf:params:oauth:grant-type:device_code");
            fixture.add_user(&user, "pw").await;
            fixture.add_client(&client, None, None).await;
            let expires_at = SystemTime::now() + Duration::from_secs(60);
            let devices = fixture.device_authorization_service();
            let device_code = random_token(16);
            let authorization = DeviceAuthorization::new(
                device_code.clone(),
                random_token(8),
                expires_at,
                client.clone(),
                Duration::from_secs(5),
            );
            devices.save(authorization.clone()).await.unwrap();
            let mut token = Token::new(random_token(16), client);
            token.user = Some(user.clone());
            token.access_token_expires_at = Some(expires_at);
            let refresh_value = random_token(16);
            let refresh = RefreshToken::new(token, refresh_value.clone());

            let exchange = fixture
                .token_store()
                .exchange_device_code(
                    &device_code,
                    &authorization,
                    IssuedToken::WithRefresh(refresh),
                )
                .await
                .unwrap();

            assert!(
                matches!(
                    &exchange,
                    CodeExchange::Exchanged(IssuedToken::WithRefresh(_))
                ),
                "{exchange:?}"
            );
            assert!(
                fixture
                    .token_store()
                    .get_refresh_token(&refresh_value)
                    .await
                    .unwrap()
                    .is_some(),
                "the refresh token the exchange carried must be saved"
            );
            assert!(
                fixture
                    .token_store()
                    .revoke_by_user(&fixture.user_id(&user))
                    .await
                    .unwrap()
            );
            assert!(
                fixture
                    .token_store()
                    .get_refresh_token(&refresh_value)
                    .await
                    .unwrap()
                    .is_none()
            );
        });
    }
}
