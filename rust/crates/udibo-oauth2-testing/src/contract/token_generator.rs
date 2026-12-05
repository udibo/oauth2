//! The `token-generator` suite (`conformance/contracts/token-generator.yaml`):
//! the strings a [`TokenGenerator`](udibo_oauth2::services::TokenGenerator)
//! mints.

use udibo_oauth2::services::{AccessTokenRequest, RefreshTokenRequest};

use super::TokenGeneratorFixture;

/// Expands to one test per `token-generator` case, in a module named
/// `token_generator_contract`, against a fresh generator from `$fixture`, a
/// [`TokenGeneratorFixture`](crate::contract::TokenGeneratorFixture). A
/// second argument, such as `tokio::test`, makes each case an `async fn`
/// under that attribute.
#[macro_export]
macro_rules! run_token_generator_contract_tests {
    ($fixture:ty $(, $attribute:meta)?) => {
        $crate::__contract_suite!(
            token_generator_contract,
            token_generator,
            ($fixture $(, $attribute)?),
            [
                produces_unique_access_tokens,
                produces_unique_refresh_tokens,
                generates_access_token_client_no_user,
            ]
        );
    };
}

/// Two access tokens for one request differ.
/// [contract:token-generator/produces-unique-access-tokens]
pub async fn produces_unique_access_tokens<F: TokenGeneratorFixture>(fixture: &F) {
    let (client, user) = (fixture.make_client(), fixture.make_user());
    let mut request = AccessTokenRequest::new(&client);
    request.user = Some(&user);
    let generator = fixture.token_generator();
    let a = generator.generate_access_token(&request).await.unwrap();
    let b = generator.generate_access_token(&request).await.unwrap();
    assert_ne!(a.expose_secret(), b.expose_secret());
}

/// Two refresh tokens for one request differ.
/// [contract:token-generator/produces-unique-refresh-tokens]
pub async fn produces_unique_refresh_tokens<F: TokenGeneratorFixture>(fixture: &F) {
    let (client, user) = (fixture.make_client(), fixture.make_user());
    let request = RefreshTokenRequest::new(&client, &user);
    let generator = fixture.token_generator();
    let a = generator.generate_refresh_token(&request).await.unwrap();
    let b = generator.generate_refresh_token(&request).await.unwrap();
    assert_ne!(a.expose_secret(), b.expose_secret());
}

/// An access token is minted for a client with no user.
/// [contract:token-generator/generates-access-token-client-no-user]
pub async fn generates_access_token_client_no_user<F: TokenGeneratorFixture>(fixture: &F) {
    let client = fixture.make_client();
    let access_token = fixture
        .token_generator()
        .generate_access_token(&AccessTokenRequest::new(&client))
        .await
        .unwrap();
    assert!(!access_token.expose_secret().is_empty());
}
