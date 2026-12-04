//! The `user-service` suite (`conformance/contracts/user-service.yaml`):
//! [`UserService`](udibo_oauth2::services::UserService) lookups and password
//! authentication.

use super::ServicesFixture;

/// Expands to one test per `user-service` case, in a module named
/// `user_service_contract`, against fresh stores from `$fixture`, a
/// [`ServicesFixture`](crate::contract::ServicesFixture). A second argument,
/// such as `tokio::test`, makes each case an `async fn` under that attribute.
#[macro_export]
macro_rules! run_user_service_contract_tests {
    ($fixture:ty $(, $attribute:meta)?) => {
        $crate::__contract_suite!(
            user_service_contract,
            user,
            ($fixture $(, $attribute)?),
            [
                get_returns_undefined_unknown_id,
                get_returns_user_known_id,
                get_authenticated_returns_undefined_unknown_username,
                get_authenticated_returns_undefined_wrong_password,
                get_authenticated_returns_user_username_password_match,
            ]
        );
    };
}

/// `get` returns nothing for an unknown id.
/// [contract:user-service/get/returns-undefined-unknown-id]
pub async fn get_returns_undefined_unknown_id<F: ServicesFixture>(fixture: &F) {
    assert!(
        fixture
            .user_service()
            .get("missing")
            .await
            .unwrap()
            .is_none()
    );
}

/// `get` returns the user for a known id.
/// [contract:user-service/get/returns-user-known-id]
pub async fn get_returns_user_known_id<F: ServicesFixture>(fixture: &F) {
    let user = fixture.make_user(1);
    let id = fixture.user_id(&user);
    fixture.add_user(&user, "secret-pw").await;
    let fetched = fixture.user_service().get(&id).await.unwrap().unwrap();
    assert_eq!(fixture.user_id(&fetched), id);
    assert_eq!(fixture.username(&fetched), fixture.username(&user));
}

/// `get_authenticated` returns nothing for an unknown username.
/// [contract:user-service/getauthenticated/returns-undefined-unknown-username]
pub async fn get_authenticated_returns_undefined_unknown_username<F: ServicesFixture>(fixture: &F) {
    let user = fixture
        .user_service()
        .get_authenticated("nobody", "x")
        .await
        .unwrap();
    assert!(user.is_none());
}

/// `get_authenticated` returns nothing for a wrong password.
/// [contract:user-service/getauthenticated/returns-undefined-wrong-password]
pub async fn get_authenticated_returns_undefined_wrong_password<F: ServicesFixture>(fixture: &F) {
    let user = fixture.make_user(2);
    fixture.add_user(&user, "right").await;
    let username = fixture.username(&user);
    let authenticated = fixture
        .user_service()
        .get_authenticated(&username, "wrong")
        .await
        .unwrap();
    assert!(authenticated.is_none());
}

/// `get_authenticated` returns the user when username and password match.
/// [contract:user-service/getauthenticated/returns-user-username-password-match]
pub async fn get_authenticated_returns_user_username_password_match<F: ServicesFixture>(
    fixture: &F,
) {
    let user = fixture.make_user(3);
    let id = fixture.user_id(&user);
    fixture.add_user(&user, "right").await;
    let username = fixture.username(&user);
    let authenticated = fixture
        .user_service()
        .get_authenticated(&username, "right")
        .await
        .unwrap();
    assert_eq!(authenticated.map(|user| fixture.user_id(&user)), Some(id));
}
