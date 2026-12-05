//! The `client-service` suite (`conformance/contracts/client-service.yaml`):
//! [`ClientService`](udibo_oauth2::services::ClientService) lookups, client
//! authentication and owner resolution.
//!
//! [`get_user`](udibo_oauth2::services::ClientService::get_user) passes
//! either way: resolving a user and resolving nothing are both conformant. A
//! client that resolves nothing is a machine client whose token carries no
//! resource owner (RFC 6749 section 4.4).

use udibo_oauth2::models::Client as _;
use udibo_oauth2::services::ClientRef;

use super::ServicesFixture;

const GRANT: &str = "client_credentials";

/// Expands to one test per `client-service` case, in a module named
/// `client_service_contract`, against fresh stores from `$fixture`, a
/// [`ServicesFixture`](crate::contract::ServicesFixture). A second argument,
/// such as `tokio::test`, makes each case an `async fn` under that attribute.
#[macro_export]
macro_rules! run_client_service_contract_tests {
    ($fixture:ty $(, $attribute:meta)?) => {
        $crate::__contract_suite!(
            client_service_contract,
            client,
            ($fixture $(, $attribute)?),
            [
                get_returns_undefined_unknown_id,
                get_returns_registered_client,
                get_authenticated_returns_public_client_without_secret,
                get_authenticated_returns_undefined_public_client_presents,
                get_authenticated_returns_public_client_presented_secret,
                get_authenticated_returns_undefined_confidential_client_no,
                get_authenticated_returns_undefined_confidential_client_wrong,
                get_authenticated_returns_confidential_client_matching_secret,
                get_user_resolves_nothing_client_registered_without,
                get_user_returns_associated_user_was_registered,
                get_user_accepts_client_id,
            ]
        );
    };
}

/// `get` returns nothing for an unknown id.
/// [contract:client-service/get/returns-undefined-unknown-id]
pub async fn get_returns_undefined_unknown_id<F: ServicesFixture>(fixture: &F) {
    assert!(
        fixture
            .client_service()
            .get("missing")
            .await
            .unwrap()
            .is_none()
    );
}

/// `get` returns the registered client.
/// [contract:client-service/get/returns-registered-client]
pub async fn get_returns_registered_client<F: ServicesFixture>(fixture: &F) {
    let client = fixture.make_client(1, GRANT);
    fixture.add_client(&client, None, None).await;
    let fetched = fixture.client_service().get(client.id()).await.unwrap();
    assert_eq!(fetched.as_ref().map(|c| c.id()), Some(client.id()));
}

async fn authenticate<F: ServicesFixture>(
    fixture: &F,
    seq: u32,
    registered: Option<&str>,
    presented: Option<&str>,
) -> bool {
    let client = fixture.make_client(seq, GRANT);
    fixture.add_client(&client, registered, None).await;
    let authenticated = fixture
        .client_service()
        .get_authenticated(client.id(), presented)
        .await
        .unwrap();
    if let Some(authenticated) = &authenticated {
        assert_eq!(authenticated.id(), client.id());
    }
    authenticated.is_some()
}

/// `get_authenticated` returns a public client presenting no secret.
/// [contract:client-service/getauthenticated/returns-public-client-without-secret]
pub async fn get_authenticated_returns_public_client_without_secret<F: ServicesFixture>(
    fixture: &F,
) {
    assert!(authenticate(fixture, 2, None, None).await);
}

/// `get_authenticated` returns nothing for a public client that presents a
/// secret.
/// [contract:client-service/getauthenticated/returns-undefined-public-client-presents]
pub async fn get_authenticated_returns_undefined_public_client_presents<F: ServicesFixture>(
    fixture: &F,
) {
    assert!(!authenticate(fixture, 9, None, Some("unissued")).await);
}

/// `get_authenticated` returns a public client whose presented secret is
/// empty.
/// [contract:client-service/getauthenticated/returns-public-client-presented-secret]
pub async fn get_authenticated_returns_public_client_presented_secret<F: ServicesFixture>(
    fixture: &F,
) {
    assert!(authenticate(fixture, 10, None, Some("")).await);
}

/// `get_authenticated` returns nothing for a confidential client presenting
/// no secret.
/// [contract:client-service/getauthenticated/returns-undefined-confidential-client-no]
pub async fn get_authenticated_returns_undefined_confidential_client_no<F: ServicesFixture>(
    fixture: &F,
) {
    assert!(!authenticate(fixture, 3, Some("secret"), None).await);
}

/// `get_authenticated` returns nothing for a confidential client with a wrong
/// secret.
/// [contract:client-service/getauthenticated/returns-undefined-confidential-client-wrong]
pub async fn get_authenticated_returns_undefined_confidential_client_wrong<F: ServicesFixture>(
    fixture: &F,
) {
    assert!(!authenticate(fixture, 4, Some("correct"), Some("wrong")).await);
}

/// `get_authenticated` returns a confidential client with its secret.
/// [contract:client-service/getauthenticated/returns-confidential-client-matching-secret]
pub async fn get_authenticated_returns_confidential_client_matching_secret<F: ServicesFixture>(
    fixture: &F,
) {
    assert!(authenticate(fixture, 5, Some("matching"), Some("matching")).await);
}

/// `get_user` resolves nothing, rather than failing, for a client registered
/// without a user.
/// [contract:client-service/getuser/resolves-nothing-client-registered-without]
pub async fn get_user_resolves_nothing_client_registered_without<F: ServicesFixture>(fixture: &F) {
    let client = fixture.make_client(6, GRANT);
    fixture.add_client(&client, None, None).await;
    let owner = fixture
        .client_service()
        .get_user(ClientRef::Client(&client))
        .await
        .unwrap();
    assert!(owner.is_none());
}

async fn owner_id<F: ServicesFixture>(
    fixture: &F,
    seq: u32,
    by_id: bool,
) -> (Option<String>, String) {
    let user = fixture.make_user(seq);
    let client = fixture.make_client(seq, GRANT);
    let user_id = fixture.user_id(&user);
    fixture.add_user(&user, "pw").await;
    fixture.add_client(&client, None, Some(&user_id)).await;
    let reference = if by_id {
        ClientRef::Id(client.id())
    } else {
        ClientRef::Client(&client)
    };
    let owner = fixture.client_service().get_user(reference).await.unwrap();
    (owner.map(|owner| fixture.user_id(&owner)), user_id)
}

/// `get_user` returns the user a client was registered with.
/// [contract:client-service/getuser/returns-associated-user-was-registered]
pub async fn get_user_returns_associated_user_was_registered<F: ServicesFixture>(fixture: &F) {
    let (owner, expected) = owner_id(fixture, 7, false).await;
    assert_eq!(owner, Some(expected));
}

/// `get_user` accepts a client id, not only a client.
/// [contract:client-service/getuser/accepts-client-id]
pub async fn get_user_accepts_client_id<F: ServicesFixture>(fixture: &F) {
    let (owner, expected) = owner_id(fixture, 8, true).await;
    assert_eq!(owner, Some(expected));
}
