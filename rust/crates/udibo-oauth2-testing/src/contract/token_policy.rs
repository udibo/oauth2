//! The `token-policy` suite (`conformance/contracts/token-policy.yaml`): the
//! decisions a [`TokenPolicy`](udibo_oauth2::services::TokenPolicy) makes
//! before a grant saves a token.
//!
//! A client with a user and one without are both exercised: the client
//! credentials grant (RFC 6749 section 4.4) has no resource owner, so the
//! grants ask for a scope decision and an access token expiry with no user.

use udibo_oauth2::services::ScopeDecision;

use super::TokenPolicyFixture;

/// Expands to one test per `token-policy` case, in a module named
/// `token_policy_contract`, against a fresh policy from `$fixture`, a
/// [`TokenPolicyFixture`](crate::contract::TokenPolicyFixture). A second
/// argument, such as `tokio::test`, makes each case an `async fn` under that
/// attribute.
#[macro_export]
macro_rules! run_token_policy_contract_tests {
    ($fixture:ty $(, $attribute:meta)?) => {
        $crate::__contract_suite!(
            token_policy_contract,
            token_policy,
            ($fixture $(, $attribute)?),
            [
                grants_supported_scope_client_user,
                accepts_scope_client_no_user,
                dates_access_expiry_after_now,
                dates_refresh_expiry_after_now,
                ends_family_after_anchor,
            ]
        );
    };
}

/// A supported scope is accepted, or granted unchanged, for a client and
/// user.
/// [contract:token-policy/grants-supported-scope-client-user]
pub async fn grants_supported_scope_client_user<F: TokenPolicyFixture>(fixture: &F) {
    let supported = fixture.supported_scope();
    let decision = fixture
        .token_policy()
        .accepted_scope(
            &fixture.make_client(),
            Some(&fixture.make_user()),
            Some(&fixture.make_scope(&supported)),
        )
        .await
        .unwrap();
    match decision {
        ScopeDecision::Accept => {}
        ScopeDecision::Grant(scope) => assert_eq!(scope.to_string(), supported),
        ScopeDecision::Reject => panic!("the supported scope must not be rejected"),
    }
}

/// A supported scope is not rejected for a client with no user.
/// [contract:token-policy/accepts-scope-client-no-user]
pub async fn accepts_scope_client_no_user<F: TokenPolicyFixture>(fixture: &F) {
    let decision = fixture
        .token_policy()
        .accepted_scope(
            &fixture.make_client(),
            None,
            Some(&fixture.make_scope(&fixture.supported_scope())),
        )
        .await
        .unwrap();
    assert_ne!(
        decision,
        ScopeDecision::Reject,
        "scope must not be rejected for lack of a user"
    );
}

/// An access token's expiry, when it has one, is after now, with and
/// without a user.
/// [contract:token-policy/dates-access-expiry-after-now]
pub async fn dates_access_expiry_after_now<F: TokenPolicyFixture>(fixture: &F) {
    let user = fixture.make_user();
    for user in [Some(&user), None] {
        let before = fixture.clock().now();
        let expires_at = fixture
            .token_policy()
            .access_token_expires_at(
                &fixture.make_client(),
                user,
                Some(&fixture.make_scope(&fixture.supported_scope())),
            )
            .await
            .unwrap();
        if let Some(expires_at) = expires_at {
            assert!(expires_at > before);
        }
    }
}

/// A refresh token's expiry, when it has one, is after now.
/// [contract:token-policy/dates-refresh-expiry-after-now]
pub async fn dates_refresh_expiry_after_now<F: TokenPolicyFixture>(fixture: &F) {
    let before = fixture.clock().now();
    let expires_at = fixture
        .token_policy()
        .refresh_token_expires_at(
            &fixture.make_client(),
            &fixture.make_user(),
            Some(&fixture.make_scope(&fixture.supported_scope())),
        )
        .await
        .unwrap();
    if let Some(expires_at) = expires_at {
        assert!(expires_at > before);
    }
}

/// A family's end, when it has one, is after its anchor.
/// [contract:token-policy/ends-family-after-anchor]
pub async fn ends_family_after_anchor<F: TokenPolicyFixture>(fixture: &F) {
    let anchor = fixture.clock().now();
    let expires_at = fixture
        .token_policy()
        .refresh_token_family_expires_at(
            &fixture.make_client(),
            Some(&fixture.make_user()),
            anchor,
            Some(&fixture.make_scope(&fixture.supported_scope())),
        )
        .await
        .unwrap();
    if let Some(expires_at) = expires_at {
        assert!(expires_at > anchor);
    }
}
