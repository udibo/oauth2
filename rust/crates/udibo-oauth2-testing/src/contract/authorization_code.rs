//! The `authorization-code-service` suite
//! (`conformance/contracts/authorization-code-service.yaml`):
//! [`AuthorizationCodeService`](udibo_oauth2::services::AuthorizationCodeService) storage and single-winner revocation.

use std::time::SystemTime;

use udibo_oauth2::models::{ActorClaim, AuthorizationCode, Client as _};
use udibo_oauth2::secret::SECRET_PLACEHOLDER;

use super::{AuthorizationCodeFixture, Setup, race, seed};

const GRANT: &str = "authorization_code";

/// Expands to one test per `authorization-code-service` case, in a
/// module named `authorization_code_service_contract`, against fresh stores
/// from `$fixture`, an
/// [`AuthorizationCodeFixture`](crate::contract::AuthorizationCodeFixture). A
/// second argument, such as `tokio::test`, makes each case an `async fn` under
/// that attribute.
#[macro_export]
macro_rules! run_authorization_code_service_contract_tests {
    ($fixture:ty $(, $attribute:meta)?) => {
        $crate::__contract_suite!(
            authorization_code_service_contract,
            authorization_code,
            ($fixture $(, $attribute)?),
            [
                generate_code_returns_unique_strings,
                expires_at_returns_future_date,
                save_get_round_trips_authorization,
                preserves_exact_resource_through_save,
                preserves_actor_through_save,
                preserves_dpop_jkt_through_save,
                get_returns_undefined_unknown_code,
                get_finds_nothing_by_placeholder_code,
                revoke_deletes_code_string,
                revoke_returns_false_unknown_code,
                revoke_answers_false_code_already,
                revoke_claims_saved_code_exactly,
            ]
        );
    };
}

type Types<F> = <F as super::ServicesFixture>::Types;

async fn setup<F: AuthorizationCodeFixture>(fixture: &F) -> Setup<F> {
    seed(fixture, GRANT).await
}

async fn new_code<F: AuthorizationCodeFixture>(
    fixture: &F,
    setup: &Setup<F>,
) -> AuthorizationCode<Types<F>> {
    let codes = fixture.authorization_code_service();
    let code = codes
        .generate_code(&setup.client, &setup.user, None)
        .await
        .unwrap();
    let expires_at = codes
        .expires_at(&setup.client, &setup.user, None)
        .await
        .unwrap();
    AuthorizationCode::new(code, expires_at, setup.client.clone(), setup.user.clone())
}

async fn saved_code<F: AuthorizationCodeFixture>(
    fixture: &F,
    setup: &Setup<F>,
) -> AuthorizationCode<Types<F>> {
    let code = new_code(fixture, setup).await;
    fixture
        .authorization_code_service()
        .save(code)
        .await
        .unwrap()
}

/// `generate_code` returns unique strings.
/// [contract:authorization-code-service/generatecode-returns-unique-strings]
pub async fn generate_code_returns_unique_strings<F: AuthorizationCodeFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let codes = fixture.authorization_code_service();
    let a = codes
        .generate_code(&setup.client, &setup.user, None)
        .await
        .unwrap();
    let b = codes
        .generate_code(&setup.client, &setup.user, None)
        .await
        .unwrap();
    assert_ne!(a, b);
}

/// `expires_at` returns a time in the future.
/// [contract:authorization-code-service/expiresat-returns-future-date]
pub async fn expires_at_returns_future_date<F: AuthorizationCodeFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let expires_at = fixture
        .authorization_code_service()
        .expires_at(&setup.client, &setup.user, None)
        .await
        .unwrap();
    assert!(expires_at > SystemTime::now());
}

/// `save` then `get` round-trips a code.
/// [contract:authorization-code-service/save-get-round-trips-authorization]
pub async fn save_get_round_trips_authorization<F: AuthorizationCodeFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let mut code = new_code(fixture, &setup).await;
    code.redirect_uri = Some("http://app/cb".to_owned());
    code.challenge = Some("abc".to_owned());
    code.challenge_method = Some("S256".to_owned());
    code.nonce = Some("nonce-1".to_owned());
    let raw = code.code.expose_secret().to_owned();
    let codes = fixture.authorization_code_service();
    codes.save(code).await.unwrap();
    let fetched = codes.get(&raw).await.unwrap().unwrap();
    assert_eq!(fetched.code.expose_secret(), raw);
    assert_eq!(fetched.client.id(), setup.client.id());
    assert_eq!(fetched.redirect_uri.as_deref(), Some("http://app/cb"));
    assert_eq!(fetched.challenge.as_deref(), Some("abc"));
    assert_eq!(fetched.nonce.as_deref(), Some("nonce-1"));
}

/// `save` and `get` keep the exact resource. Skipped when
/// [`supported_resource`](AuthorizationCodeFixture::supported_resource) is
/// `None`.
/// [contract:authorization-code-service/preserves-exact-resource-through-save]
pub async fn preserves_exact_resource_through_save<F: AuthorizationCodeFixture>(fixture: &F) {
    let Some(resource) = fixture.supported_resource() else {
        return;
    };
    let setup = setup(fixture).await;
    let mut code = new_code(fixture, &setup).await;
    code.resource = Some(resource.clone());
    let raw = code.code.expose_secret().to_owned();
    let codes = fixture.authorization_code_service();
    let saved = codes.save(code).await.unwrap();
    assert_eq!(saved.resource.as_deref(), Some(resource.as_str()));
    assert_eq!(
        codes
            .get(&raw)
            .await
            .unwrap()
            .and_then(|code| code.resource),
        Some(resource),
        "a store must retain the accepted resource, not just return its input from save"
    );
}

/// Preserve the RFC 9449 thumbprint when the fixture enables code binding.
/// [contract:authorization-code-service/preserves-dpop-jkt-through-save]
pub async fn preserves_dpop_jkt_through_save<F: AuthorizationCodeFixture>(fixture: &F) {
    if !fixture.supports_dpop_jkt() {
        return;
    }
    let setup = setup(fixture).await;
    let mut code = new_code(fixture, &setup).await;
    let thumbprint = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";
    code.dpop_jkt = Some(thumbprint.to_owned());
    let raw = code.code.expose_secret().to_owned();
    let codes = fixture.authorization_code_service();
    let saved = codes.save(code).await.unwrap();
    assert_eq!(saved.dpop_jkt.as_deref(), Some(thumbprint));
    let found = codes.get(&raw).await.unwrap().unwrap();
    assert_eq!(found.dpop_jkt.as_deref(), Some(thumbprint));
}

/// `save` and `get` keep the RFC 8693 actor. Skipped unless
/// [`supports_actor`](AuthorizationCodeFixture::supports_actor).
/// [contract:authorization-code-service/preserves-actor-through-save]
pub async fn preserves_actor_through_save<F: AuthorizationCodeFixture>(fixture: &F) {
    if !fixture.supports_actor() {
        return;
    }
    let setup = setup(fixture).await;
    let mut code = new_code(fixture, &setup).await;
    let actor = ActorClaim {
        sub: "support-7".to_owned(),
        client_id: "support-console".to_owned(),
        act: Some(Box::new(ActorClaim {
            sub: "agent".to_owned(),
            client_id: "agent-client".to_owned(),
            act: None,
        })),
    };
    code.actor = Some(actor.clone());
    let raw = code.code.expose_secret().to_owned();
    let codes = fixture.authorization_code_service();
    let saved = codes.save(code).await.unwrap();
    assert_eq!(saved.actor.as_ref(), Some(&actor));
    assert_eq!(
        codes.get(&raw).await.unwrap().and_then(|code| code.actor),
        Some(actor),
        "a store must retain the actor, not just return its input from save"
    );
}

/// `get` returns nothing for an unknown code.
/// [contract:authorization-code-service/get-returns-undefined-unknown-code]
pub async fn get_returns_undefined_unknown_code<F: AuthorizationCodeFixture>(fixture: &F) {
    setup(fixture).await;
    assert!(
        fixture
            .authorization_code_service()
            .get("missing")
            .await
            .unwrap()
            .is_none()
    );
}

/// `get` finds nothing for the text a secret prints, with a code saved.
/// [contract:authorization-code-service/get-finds-nothing-by-placeholder-code]
pub async fn get_finds_nothing_by_placeholder_code<F: AuthorizationCodeFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let code = new_code(fixture, &setup).await;
    let codes = fixture.authorization_code_service();
    codes.save(code).await.unwrap();
    assert!(
        codes.get(SECRET_PLACEHOLDER).await.unwrap().is_none(),
        "a store that saved the placeholder instead of the exposed code keys every code by it"
    );
}

/// `revoke` deletes a code given as a string.
/// [contract:authorization-code-service/revoke-deletes-code-string]
pub async fn revoke_deletes_code_string<F: AuthorizationCodeFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let code = saved_code(fixture, &setup).await;
    let raw = code.code.expose_secret();
    let codes = fixture.authorization_code_service();
    assert!(codes.revoke(raw).await.unwrap());
    assert!(codes.get(raw).await.unwrap().is_none());
}

/// `revoke` answers `false` for an unknown code.
/// [contract:authorization-code-service/revoke-returns-false-unknown-code]
pub async fn revoke_returns_false_unknown_code<F: AuthorizationCodeFixture>(fixture: &F) {
    setup(fixture).await;
    let revoked = fixture
        .authorization_code_service()
        .revoke("missing")
        .await
        .unwrap();
    assert!(!revoked);
}

/// `revoke` answers `false` for a code it already revoked.
/// [contract:authorization-code-service/revoke-answers-false-code-already]
pub async fn revoke_answers_false_code_already<F: AuthorizationCodeFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let code = saved_code(fixture, &setup).await;
    let codes = fixture.authorization_code_service();
    let saved = codes.get(code.code.expose_secret()).await.unwrap().unwrap();
    assert!(codes.revoke(saved.code.expose_secret()).await.unwrap());
    assert!(
        !codes.revoke(saved.code.expose_secret()).await.unwrap(),
        "a token request without exchange_code claims the code by revoking it; a second true lets a replay mint another token"
    );
}

/// `revoke` claims a saved code for exactly one of several concurrent
/// callers.
/// [contract:authorization-code-service/revoke-claims-saved-code-exactly]
pub async fn revoke_claims_saved_code_exactly<F: AuthorizationCodeFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let code = saved_code(fixture, &setup).await;
    let codes = fixture.authorization_code_service();
    let saved = codes.get(code.code.expose_secret()).await.unwrap().unwrap();
    let claims = race(|_| {
        let copy = saved.clone();
        async move { codes.revoke(copy.code.expose_secret()).await.unwrap() }
    })
    .await;
    assert_eq!(
        claims.iter().filter(|claimed| **claimed).count(),
        1,
        "overlapping exchanges of one code must not each be told they claimed it"
    );
    assert!(
        codes
            .get(code.code.expose_secret())
            .await
            .unwrap()
            .is_none()
    );
}
