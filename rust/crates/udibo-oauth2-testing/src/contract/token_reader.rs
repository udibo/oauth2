//! The `token-reader` suite (`conformance/contracts/token-reader.yaml`):
//! what a [`TokenReader`](udibo_oauth2::services::TokenReader) resolves an
//! access token to, for any reader a resource server reads tokens through.

use super::TokenReaderFixture;

/// Expands to one test per `token-reader` case, in a module named
/// `token_reader_contract`, against a fresh reader from `$fixture`, a
/// [`TokenReaderFixture`](crate::contract::TokenReaderFixture). A second
/// argument, such as `tokio::test`, makes each case an `async fn` under that
/// attribute.
#[macro_export]
macro_rules! run_token_reader_contract_tests {
    ($fixture:ty $(, $attribute:meta)?) => {
        $crate::__contract_suite!(
            token_reader_contract,
            token_reader,
            ($fixture $(, $attribute)?),
            [
                echoes_back_access_token_was,
                projects_client_token_was_issued,
                projects_user_token_was_issued,
                exposes_granted_scope,
                exposes_expiry_token_carries,
                resolves_none_tokens_cannot_validate,
            ]
        );
    };
}

/// Echoes back the access token it was given.
/// [contract:token-reader/echoes-back-access-token-was]
pub async fn echoes_back_access_token_was<F: TokenReaderFixture>(fixture: &F) {
    let case = fixture.setup().await;
    let token = fixture
        .token_reader()
        .get_token(&case.valid_access_token)
        .await
        .unwrap()
        .expect("the reader should resolve the valid access token");
    assert_eq!(token.access_token.expose_secret(), case.valid_access_token);
}

/// Projects the client the token was issued to.
/// [contract:token-reader/projects-client-token-was-issued]
pub async fn projects_client_token_was_issued<F: TokenReaderFixture>(fixture: &F) {
    use udibo_oauth2::models::Client as _;
    let case = fixture.setup().await;
    let token = fixture
        .token_reader()
        .get_token(&case.valid_access_token)
        .await
        .unwrap()
        .expect("the reader should resolve the valid access token");
    assert_eq!(token.client.id(), case.client_id);
}

/// Projects the user the token was issued for.
/// [contract:token-reader/projects-user-token-was-issued]
pub async fn projects_user_token_was_issued<F: TokenReaderFixture>(fixture: &F) {
    let case = fixture.setup().await;
    let token = fixture
        .token_reader()
        .get_token(&case.valid_access_token)
        .await
        .unwrap()
        .expect("the reader should resolve the valid access token");
    assert_eq!(
        token.user.as_ref().map(|user| fixture.user_id(user)),
        case.user_id
    );
}

/// Exposes the granted scope.
/// [contract:token-reader/exposes-granted-scope]
pub async fn exposes_granted_scope<F: TokenReaderFixture>(fixture: &F) {
    let case = fixture.setup().await;
    let token = fixture
        .token_reader()
        .get_token(&case.valid_access_token)
        .await
        .unwrap()
        .expect("the reader should resolve the valid access token");
    assert_eq!(token.scope.map(|scope| scope.to_string()), case.scope);
}

/// Exposes the expiry the token carries. TypeScript checks it is a `Date`;
/// here the type guarantees it, so the case checks the value.
/// [contract:token-reader/exposes-expiry-date-token-carries]
pub async fn exposes_expiry_token_carries<F: TokenReaderFixture>(fixture: &F) {
    let case = fixture.setup().await;
    let token = fixture
        .token_reader()
        .get_token(&case.valid_access_token)
        .await
        .unwrap()
        .expect("the reader should resolve the valid access token");
    assert_eq!(token.access_token_expires_at, case.expires_at);
}

/// Resolves `None` for tokens it cannot validate.
/// [contract:token-reader/resolves-undefined-tokens-cannot-validate]
pub async fn resolves_none_tokens_cannot_validate<F: TokenReaderFixture>(fixture: &F) {
    let case = fixture.setup().await;
    for access_token in &case.invalid_access_tokens {
        assert!(
            fixture
                .token_reader()
                .get_token(access_token)
                .await
                .unwrap()
                .is_none(),
            "expected {access_token} to resolve to None"
        );
    }
}
