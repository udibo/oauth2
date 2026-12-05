//! The `dpop-token-storage` suite
//! (`conformance/contracts/dpop-token-storage.yaml`): a
//! [`TokenStore`](udibo_oauth2::services::TokenStore) keeps a token's DPoP
//! key binding (RFC 9449 section 6). A store that drops it turns a
//! sender-constrained token into a bearer token.

use std::time::{Duration, SystemTime};

use udibo_oauth2::crypto::random_token;
use udibo_oauth2::models::{RefreshToken, Token, TokenConfirmation};

use super::TokenStoreFixture;

/// Expands to one test per `dpop-token-storage` case, in a module named
/// `dpop_token_storage_contract`, against fresh stores from `$fixture`, a
/// [`TokenStoreFixture`](crate::contract::TokenStoreFixture). A second
/// argument, such as `tokio::test`, makes each case an `async fn` under that
/// attribute.
#[macro_export]
macro_rules! run_dpop_token_storage_contract_tests {
    ($fixture:ty $(, $attribute:meta)?) => {
        $crate::__contract_suite!(
            dpop_token_storage_contract,
            dpop_token_storage,
            ($fixture $(, $attribute)?),
            [
                keeps_bound_tokens_confirmation_through,
                reads_token_saved_without_confirmation,
            ]
        );
    };
}

type Types<F> = <F as super::ServicesFixture>::Types;

async fn save<F: TokenStoreFixture>(fixture: &F, jkt: Option<&str>) -> RefreshToken<Types<F>> {
    let user = fixture.make_user(1);
    let client = fixture.make_client(1, "authorization_code");
    fixture.add_user(&user, "password").await;
    fixture.add_client(&client, None, None).await;
    let hour = SystemTime::now() + Duration::from_secs(3600);
    let mut token = Token::new(random_token(16), client);
    token.user = Some(user);
    token.access_token_expires_at = Some(hour);
    token.confirmation = jkt.map(|jkt| TokenConfirmation {
        jkt: jkt.to_owned(),
    });
    let mut record = RefreshToken::new(token, random_token(16));
    record.refresh_token_expires_at = Some(hour);
    fixture
        .token_store()
        .save_refresh_token(record.clone())
        .await
        .unwrap();
    record
}

/// A bound token keeps its confirmation through every read.
/// [contract:dpop-token-storage/keeps-bound-tokens-confirmation-through]
pub async fn keeps_bound_tokens_confirmation_through<F: TokenStoreFixture>(fixture: &F) {
    let jkt = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I";
    let record = save(fixture, Some(jkt)).await;
    let store = fixture.token_store();
    let expected = Some(TokenConfirmation {
        jkt: jkt.to_owned(),
    });
    assert_eq!(
        store
            .get_token(record.token.access_token.expose_secret())
            .await
            .unwrap()
            .and_then(|token| token.confirmation),
        expected
    );
    assert_eq!(
        store
            .get_refresh_token(record.refresh_token.expose_secret())
            .await
            .unwrap()
            .and_then(|token| token.token.confirmation),
        expected
    );
}

/// A token saved without a confirmation reads back without one.
/// [contract:dpop-token-storage/reads-token-saved-without-confirmation]
pub async fn reads_token_saved_without_confirmation<F: TokenStoreFixture>(fixture: &F) {
    let record = save(fixture, None).await;
    let read = fixture
        .token_store()
        .get_token(record.token.access_token.expose_secret())
        .await
        .unwrap()
        .expect("the saved token should be found");
    assert!(read.confirmation.is_none());
}
