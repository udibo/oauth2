//! The `token-store` suite (`conformance/contracts/token-store.yaml`):
//! [`TokenStore`](udibo_oauth2::services::TokenStore) persistence, lookup and
//! revocation by value, by user and by authorization code, plus the
//! single-caller contract of rotation.
//!
//! Tokens with a user and tokens without one are both exercised: the client
//! credentials grant (RFC 6749 section 4.4) has no resource owner, so a store
//! that requires a user cannot hold a machine token.
//! `token-rotation` checks rotation under concurrent callers.

use std::time::{Duration, SystemTime};

use udibo_oauth2::OAuth2Types;
use udibo_oauth2::crypto::random_token;
use udibo_oauth2::models::{Client as _, RefreshToken, Token};
use udibo_oauth2::secret::SECRET_PLACEHOLDER;
use udibo_oauth2::services::TokenTypeHint;

use super::{TokenStoreFixture, race};

const GRANT: &str = "authorization_code";

/// Expands to one test per `token-store` case, in a module named
/// `token_store_contract`, against fresh stores from `$fixture`, a
/// [`TokenStoreFixture`](crate::contract::TokenStoreFixture). A second
/// argument, such as `tokio::test`, makes each case an `async fn` under that
/// attribute.
#[macro_export]
macro_rules! run_token_store_contract_tests {
    ($fixture:ty $(, $attribute:meta)?) => {
        $crate::__contract_suite!(
            token_store_contract,
            token_store,
            ($fixture $(, $attribute)?),
            [
                preserves_exact_resource_through_save,
                resource_bound_refresh_preserves_exact_resource_through_save,
                resource_bound_refresh_preserves_exact_resource_rotations_successor,
                save_get_token_round_trips_access_only_token,
                save_get_token_returns_undefined_unknown_access_token,
                save_get_token_finds_nothing_by_placeholder_access_token,
                tokens_no_user_round_trips_token_no_user,
                tokens_no_user_revokes_token_no_user,
                save_get_refresh_token_round_trips_refresh_token,
                save_get_refresh_token_returns_undefined_unknown_refresh_token,
                save_get_refresh_token_finds_nothing_by_placeholder_refresh_token,
                revoke_revokes_access_token_string,
                revoke_revokes_refresh_token_string_hint,
                revoke_returns_false_unknown_token_string,
                revoke_answers_true_only_call_removed,
                revoke_claims_saved_refresh_token_exactly,
                revoke_by_user_revokes_every_access_refresh_token,
                revoke_by_user_keeps_users_families_revoked_after,
                revoke_by_user_answers_false_user_no_tokens,
                revoke_code_revokes_every_token_issued_under,
                revoke_code_returns_false_no_tokens_were,
                revoke_code_revokes_nothing_client_other_than,
                revoke_code_revokes_client_codes_tokens_were,
                revoke_code_revokes_nothing_rotated_family_client,
                revoke_code_ignores_presenting_client_any,
                revoke_code_revokes_nothing_code_verifier_hash_other_than,
                revoke_code_revokes_code_verifier_hash_codes_tokens_were,
                revoke_code_revokes_nothing_another_client_presents,
                revoke_code_revokes_nothing_code_verifier_hash_codes_tokens,
                revoke_code_revokes_code_saved_code_verifier_hash_none,
                revoke_code_revokes_nothing_rotated_family_code_verifier_hash,
                revoke_code_ignores_presented_verifier_replay,
                rotation_keeps_rotated_out_refresh_token,
                rotation_does_not_report_live_refresh,
                rotation_returns_undefined_refresh_token_was,
                rotation_revokes_every_live_member_replayed,
                rotation_leaves_other_families_untouched,
                rotation_returns_false_family_has_no,
                rotation_rotates_call_parent_spent_stamped,
                rotation_refuses_rotate_refresh_token_no,
                rotation_finds_rotated_out_tokens_family,
                rotation_revokes_rotated_successors_replayed_codes,
                rotation_leaves_rotated_at_unset_token_revoked,
                rotation_reports_whether_family_still_has,
                rotation_does_not_count_expired_refresh,
                rotation_returns_tombstone_token_inside_replay,
                rotation_judges_rotated_out_token_inside,
            ]
        );
    };
}

type Types<F> = <F as super::ServicesFixture>::Types;
type Client<F> = <Types<F> as OAuth2Types>::Client;
type User<F> = <Types<F> as OAuth2Types>::User;

struct Setup<F: TokenStoreFixture> {
    client: Client<F>,
    user: User<F>,
}

async fn setup<F: TokenStoreFixture>(fixture: &F) -> Setup<F> {
    let user = fixture.make_user(1);
    let client = fixture.make_client(1, GRANT);
    fixture.add_user(&user, "pw").await;
    fixture.add_client(&client, None, None).await;
    Setup { client, user }
}

fn value() -> String {
    random_token(16)
}

fn after(seconds: u64) -> SystemTime {
    SystemTime::now() + Duration::from_secs(seconds)
}

fn verifier_hash() -> String {
    udibo_oauth2::crypto::sha256_hash(&random_token(32))
}

fn token<F: TokenStoreFixture>(setup: &Setup<F>) -> Token<Types<F>> {
    let mut token = Token::new(value(), setup.client.clone());
    token.user = Some(setup.user.clone());
    token
}

fn family_member<F: TokenStoreFixture>(
    setup: &Setup<F>,
    family_id: &str,
    refresh_token_expires_at: SystemTime,
) -> RefreshToken<Types<F>> {
    let mut access = token(setup);
    access.access_token_expires_at = Some(after(60));
    let mut member = RefreshToken::new(access, value());
    member.refresh_token_expires_at = Some(refresh_token_expires_at);
    member.family_id = Some(family_id.to_owned());
    member.family_created_at = Some(SystemTime::now() - Duration::from_secs(60));
    member
}

async fn save_member<F: TokenStoreFixture>(
    fixture: &F,
    setup: &Setup<F>,
    family_id: &str,
) -> RefreshToken<Types<F>> {
    let member = family_member(setup, family_id, after(600));
    fixture
        .token_store()
        .save_refresh_token(member.clone())
        .await
        .unwrap();
    member
}

async fn is_live<F: TokenStoreFixture>(fixture: &F, token: &RefreshToken<Types<F>>) -> bool {
    let store = fixture.token_store();
    store
        .get_refresh_token(token.refresh_token.expose_secret())
        .await
        .unwrap()
        .is_some()
        || store
            .get_token(token.token.access_token.expose_secret())
            .await
            .unwrap()
            .is_some()
}

async fn access_live<F: TokenStoreFixture>(fixture: &F, access_token: &str) -> bool {
    fixture
        .token_store()
        .get_token(access_token)
        .await
        .unwrap()
        .is_some()
}

async fn refresh_live<F: TokenStoreFixture>(fixture: &F, token: &RefreshToken<Types<F>>) -> bool {
    fixture
        .token_store()
        .get_refresh_token(token.refresh_token.expose_secret())
        .await
        .unwrap()
        .is_some()
}

async fn revoked<F: TokenStoreFixture>(
    fixture: &F,
    token: &RefreshToken<Types<F>>,
) -> Option<RefreshToken<Types<F>>> {
    fixture
        .token_store()
        .get_revoked_refresh_token(token.refresh_token.expose_secret())
        .await
        .unwrap()
}

async fn rotate_to<F: TokenStoreFixture>(
    fixture: &F,
    current: &RefreshToken<Types<F>>,
    next: &RefreshToken<Types<F>>,
) {
    assert!(
        fixture
            .token_store()
            .rotate(current, next.clone())
            .await
            .unwrap()
            .is_some()
    );
}

/// The exact resource survives save and lookup, with and without a user.
/// [contract:token-store/preserves-exact-resource-through-save]
pub async fn preserves_exact_resource_through_save<F: TokenStoreFixture>(fixture: &F) {
    let Some(resource) = fixture.supported_resource() else {
        return;
    };
    let setup = setup(fixture).await;
    for with_user in [false, true] {
        let mut token = token(&setup);
        if !with_user {
            token.user = None;
        }
        token.scope = Some(fixture.make_scope(&fixture.supported_scope()));
        token.resource = Some(resource.clone());
        let saved = fixture.token_store().save(token.clone()).await.unwrap();
        assert_eq!(saved.resource.as_deref(), Some(resource.as_str()));
        let read = fixture
            .token_store()
            .get_token(token.access_token.expose_secret())
            .await
            .unwrap();
        assert_eq!(
            read.and_then(|read| read.resource).as_deref(),
            Some(resource.as_str()),
            "a store must retain the accepted target, not just return its input from save"
        );
    }
}

fn bound_member<F: TokenStoreFixture>(
    fixture: &F,
    setup: &Setup<F>,
    family_id: &str,
    resource: &str,
) -> RefreshToken<Types<F>> {
    let mut member = family_member(setup, family_id, after(600));
    member.token.scope = Some(fixture.make_scope(&fixture.supported_scope()));
    member.token.resource = Some(resource.to_owned());
    member
}

/// A bound refresh token keeps its exact resource through save,
/// `get_token` and `get_refresh_token`.
/// [contract:token-store/resource-bound-refresh/preserves-exact-resource-through-save]
pub async fn resource_bound_refresh_preserves_exact_resource_through_save<F: TokenStoreFixture>(
    fixture: &F,
) {
    let Some(resource) = fixture.supported_refresh_resource() else {
        return;
    };
    let setup = setup(fixture).await;
    let token = bound_member(fixture, &setup, &fixture.make_family_id(), &resource);
    let store = fixture.token_store();
    let saved = store.save_refresh_token(token.clone()).await.unwrap();
    assert_eq!(saved.token.resource.as_deref(), Some(resource.as_str()));
    assert_eq!(
        store
            .get_refresh_token(token.refresh_token.expose_secret())
            .await
            .unwrap()
            .and_then(|read| read.token.resource)
            .as_deref(),
        Some(resource.as_str()),
        "get_refresh_token must restore the binding, or refresh mints unbound tokens"
    );
    assert_eq!(
        store
            .get_token(token.token.access_token.expose_secret())
            .await
            .unwrap()
            .and_then(|read| read.resource)
            .as_deref(),
        Some(resource.as_str())
    );
}

/// A rotation's successor and the rotated-out record keep the exact
/// resource.
/// [contract:token-store/resource-bound-refresh/preserves-exact-resource-rotations-successor]
pub async fn resource_bound_refresh_preserves_exact_resource_rotations_successor<
    F: TokenStoreFixture,
>(
    fixture: &F,
) {
    let Some(resource) = fixture.supported_refresh_resource() else {
        return;
    };
    let setup = setup(fixture).await;
    let family_id = fixture.make_family_id();
    let current = bound_member(fixture, &setup, &family_id, &resource);
    let store = fixture.token_store();
    store.save_refresh_token(current.clone()).await.unwrap();
    let next = bound_member(fixture, &setup, &family_id, &resource);
    let rotated = store.rotate(&current, next.clone()).await.unwrap();
    assert_eq!(
        rotated
            .and_then(|rotated| rotated.token.resource)
            .as_deref(),
        Some(resource.as_str())
    );
    assert_eq!(
        store
            .get_refresh_token(next.refresh_token.expose_secret())
            .await
            .unwrap()
            .and_then(|read| read.token.resource)
            .as_deref(),
        Some(resource.as_str())
    );
    assert_eq!(
        store
            .get_token(next.token.access_token.expose_secret())
            .await
            .unwrap()
            .and_then(|read| read.resource)
            .as_deref(),
        Some(resource.as_str())
    );
    assert_eq!(
        revoked(fixture, &current)
            .await
            .and_then(|read| read.token.resource)
            .as_deref(),
        Some(resource.as_str())
    );
}

/// `save`, then `get_token`, round-trips an access-only token.
/// [contract:token-store/save-gettoken/round-trips-access-only-token]
pub async fn save_get_token_round_trips_access_only_token<F: TokenStoreFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let expires_at = after(60);
    let mut token = token(&setup);
    token.access_token_expires_at = Some(expires_at);
    fixture.token_store().save(token.clone()).await.unwrap();
    let fetched = fixture
        .token_store()
        .get_token(token.access_token.expose_secret())
        .await
        .unwrap()
        .expect("the saved token should be found");
    assert_eq!(fetched.client.id(), setup.client.id());
    assert_eq!(
        fetched.user.as_ref().map(|user| fixture.user_id(user)),
        Some(fixture.user_id(&setup.user))
    );
    let millis = |time: SystemTime| {
        time.duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_millis()
    };
    assert_eq!(
        fetched.access_token_expires_at.map(millis),
        Some(millis(expires_at))
    );
}

/// `get_token` returns nothing for an unknown access token.
/// [contract:token-store/save-gettoken/returns-undefined-unknown-access-token]
pub async fn save_get_token_returns_undefined_unknown_access_token<F: TokenStoreFixture>(
    fixture: &F,
) {
    setup(fixture).await;
    assert!(!access_live(fixture, "nope").await);
}

/// `get_token` finds nothing for the text a secret prints, with a token saved.
/// [contract:token-store/save-gettoken/finds-nothing-by-placeholder-access-token]
pub async fn save_get_token_finds_nothing_by_placeholder_access_token<F: TokenStoreFixture>(
    fixture: &F,
) {
    let setup = setup(fixture).await;
    fixture.token_store().save(token(&setup)).await.unwrap();
    assert!(
        !access_live(fixture, SECRET_PLACEHOLDER).await,
        "a store that saved the placeholder instead of the exposed token keys every token by it"
    );
}

/// A token with no user round-trips.
/// [contract:token-store/tokens-no-user/round-trips-token-no-user]
pub async fn tokens_no_user_round_trips_token_no_user<F: TokenStoreFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let token = Token::new(value(), setup.client.clone());
    fixture.token_store().save(token.clone()).await.unwrap();
    let fetched = fixture
        .token_store()
        .get_token(token.access_token.expose_secret())
        .await
        .unwrap()
        .expect("a machine token should be found");
    assert_eq!(fetched.client.id(), setup.client.id());
    assert!(fetched.user.is_none());
}

/// A token with no user can be revoked.
/// [contract:token-store/tokens-no-user/revokes-token-no-user]
pub async fn tokens_no_user_revokes_token_no_user<F: TokenStoreFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let token = Token::new(value(), setup.client.clone());
    let access_token = token.access_token.expose_secret().to_owned();
    fixture.token_store().save(token).await.unwrap();
    assert!(
        fixture
            .token_store()
            .revoke(&access_token, TokenTypeHint::AccessToken)
            .await
            .unwrap()
    );
    assert!(!access_live(fixture, &access_token).await);
}

/// `save_refresh_token`, then `get_refresh_token`, round-trips a refresh
/// token.
/// [contract:token-store/save-getrefreshtoken/round-trips-refresh-token]
pub async fn save_get_refresh_token_round_trips_refresh_token<F: TokenStoreFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let mut access = token(&setup);
    access.access_token_expires_at = Some(after(60));
    let mut record = RefreshToken::new(access, value());
    record.refresh_token_expires_at = Some(after(600));
    fixture
        .token_store()
        .save_refresh_token(record.clone())
        .await
        .unwrap();
    let fetched = fixture
        .token_store()
        .get_refresh_token(record.refresh_token.expose_secret())
        .await
        .unwrap()
        .expect("the saved refresh token should be found");
    assert_eq!(fetched.token.client.id(), setup.client.id());
}

/// `get_refresh_token` finds nothing for the text a secret prints, with a
/// refresh token saved.
/// [contract:token-store/save-getrefreshtoken/finds-nothing-by-placeholder-refresh-token]
pub async fn save_get_refresh_token_finds_nothing_by_placeholder_refresh_token<
    F: TokenStoreFixture,
>(
    fixture: &F,
) {
    let setup = setup(fixture).await;
    let mut access = token(&setup);
    access.access_token_expires_at = Some(after(60));
    let mut record = RefreshToken::new(access, value());
    record.refresh_token_expires_at = Some(after(600));
    fixture
        .token_store()
        .save_refresh_token(record)
        .await
        .unwrap();
    assert!(
        fixture
            .token_store()
            .get_refresh_token(SECRET_PLACEHOLDER)
            .await
            .unwrap()
            .is_none(),
        "a store that saved the placeholder instead of the exposed token keys every token by it"
    );
}

/// `get_refresh_token` returns nothing for an unknown refresh token.
/// [contract:token-store/save-getrefreshtoken/returns-undefined-unknown-refresh-token]
pub async fn save_get_refresh_token_returns_undefined_unknown_refresh_token<
    F: TokenStoreFixture,
>(
    fixture: &F,
) {
    setup(fixture).await;
    assert!(
        fixture
            .token_store()
            .get_refresh_token("nope")
            .await
            .unwrap()
            .is_none()
    );
}

/// `revoke` by access token string.
/// [contract:token-store/revoke/revokes-access-token-string]
pub async fn revoke_revokes_access_token_string<F: TokenStoreFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let token = token(&setup);
    let access_token = token.access_token.expose_secret().to_owned();
    fixture.token_store().save(token).await.unwrap();
    assert!(
        fixture
            .token_store()
            .revoke(&access_token, TokenTypeHint::AccessToken)
            .await
            .unwrap()
    );
    assert!(!access_live(fixture, &access_token).await);
}

/// `revoke` by refresh token string when the type is a refresh token.
/// [contract:token-store/revoke/revokes-refresh-token-string-hint]
pub async fn revoke_revokes_refresh_token_string_hint<F: TokenStoreFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let record = RefreshToken::new(token(&setup), value());
    fixture
        .token_store()
        .save_refresh_token(record.clone())
        .await
        .unwrap();
    assert!(
        fixture
            .token_store()
            .revoke(
                record.refresh_token.expose_secret(),
                TokenTypeHint::RefreshToken
            )
            .await
            .unwrap()
    );
    assert!(!refresh_live(fixture, &record).await);
    assert!(!access_live(fixture, record.token.access_token.expose_secret()).await);
}

/// `revoke` answers `false` for an unknown token.
/// [contract:token-store/revoke/returns-false-unknown-token-string]
pub async fn revoke_returns_false_unknown_token_string<F: TokenStoreFixture>(fixture: &F) {
    setup(fixture).await;
    assert!(
        !fixture
            .token_store()
            .revoke("missing", TokenTypeHint::AccessToken)
            .await
            .unwrap()
    );
}

/// `revoke` answers `true` only for the call that removed a live token.
/// [contract:token-store/revoke/answers-true-only-call-removed]
pub async fn revoke_answers_true_only_call_removed<F: TokenStoreFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let token = token(&setup);
    let access_token = token.access_token.expose_secret().to_owned();
    let store = fixture.token_store();
    assert!(
        !store
            .revoke(&access_token, TokenTypeHint::AccessToken)
            .await
            .unwrap(),
        "a token that was never saved was not revoked by this call; answering true makes a single-use check built on the result inert"
    );
    store.save(token).await.unwrap();
    assert!(
        store
            .revoke(&access_token, TokenTypeHint::AccessToken)
            .await
            .unwrap()
    );
    assert!(
        !store
            .revoke(&access_token, TokenTypeHint::AccessToken)
            .await
            .unwrap()
    );
}

/// `revoke` claims a saved refresh token for exactly one of several
/// concurrent callers.
/// [contract:token-store/revoke/claims-saved-refresh-token-exactly]
pub async fn revoke_claims_saved_refresh_token_exactly<F: TokenStoreFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let token = save_member(fixture, &setup, &fixture.make_family_id()).await;
    let store = fixture.token_store();
    let refresh_token = token.refresh_token.expose_secret();
    let claims = race(|_| async move {
        store
            .revoke(refresh_token, TokenTypeHint::RefreshToken)
            .await
            .unwrap()
    })
    .await;
    assert_eq!(
        claims.iter().filter(|claimed| **claimed).count(),
        1,
        "revoke reports whether this call ended the token; a revoke that reads then deletes answers true to every overlapping caller, so a single-use check built on it is inert"
    );
    assert!(!refresh_live(fixture, &token).await);
}

/// `revoke_by_user` revokes every access and refresh token issued to the
/// user and no one else's.
/// [contract:token-store/revokebyuser/revokes-every-access-refresh-token]
pub async fn revoke_by_user_revokes_every_access_refresh_token<F: TokenStoreFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let other = fixture.make_user(2);
    fixture.add_user(&other, "pw").await;
    let store = fixture.token_store();
    let first = save_member(fixture, &setup, &fixture.make_family_id()).await;
    let second = save_member(fixture, &setup, &fixture.make_family_id()).await;
    let mut access_only = token(&setup);
    access_only.access_token_expires_at = Some(after(60));
    store.save(access_only.clone()).await.unwrap();
    let mut familyless = family_member(&setup, &fixture.make_family_id(), after(600));
    familyless.family_id = None;
    familyless.family_created_at = None;
    store.save_refresh_token(familyless.clone()).await.unwrap();
    let mut others = family_member(&setup, &fixture.make_family_id(), after(600));
    others.token.user = Some(other.clone());
    store.save_refresh_token(others.clone()).await.unwrap();

    assert!(
        store
            .revoke_by_user(&fixture.user_id(&setup.user))
            .await
            .unwrap()
    );

    for token in [&first, &second, &familyless] {
        assert!(
            !is_live(fixture, token).await,
            "revoke_by_user must end every refresh token and access token issued to the user"
        );
    }
    assert!(
        !access_live(fixture, access_only.access_token.expose_secret()).await,
        "revoke_by_user must end an access token issued without a refresh token"
    );
    assert!(
        is_live(fixture, &others).await,
        "revoke_by_user must leave another user's tokens live"
    );
    assert!(
        !store
            .revoke_by_user(&fixture.user_id(&setup.user))
            .await
            .unwrap(),
        "revoke_by_user answers true only when it removed a live token"
    );
}

/// The user's families stay revoked after `revoke_by_user`.
/// [contract:token-store/revokebyuser/keeps-users-families-revoked-after]
pub async fn revoke_by_user_keeps_users_families_revoked_after<F: TokenStoreFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let family = fixture.make_family_id();
    let parent = save_member(fixture, &setup, &family).await;
    let successor = family_member(&setup, &family, after(600));
    let store = fixture.token_store();

    store
        .revoke_by_user(&fixture.user_id(&setup.user))
        .await
        .unwrap();
    assert!(
        store
            .rotate(&parent, successor.clone())
            .await
            .unwrap()
            .is_none(),
        "a rotation after revoke_by_user must not succeed"
    );
    assert!(
        !is_live(fixture, &successor).await,
        "a successor a rotation saves after revoke_by_user must be stored already revoked, so a refresh racing the sweep cannot outlive it"
    );
}

/// `revoke_by_user` answers `false` for a user with no tokens.
/// [contract:token-store/revokebyuser/answers-false-user-no-tokens]
pub async fn revoke_by_user_answers_false_user_no_tokens<F: TokenStoreFixture>(fixture: &F) {
    setup(fixture).await;
    assert!(
        !fixture
            .token_store()
            .revoke_by_user("no-such-user")
            .await
            .unwrap()
    );
}

async fn issue_from_code<F: TokenStoreFixture>(
    fixture: &F,
    setup: &Setup<F>,
    code: &str,
    code_verifier_hash: Option<String>,
) -> String {
    let mut token = token(setup);
    token.code = Some(code.into());
    token.code_verifier_hash = code_verifier_hash;
    let access_token = token.access_token.expose_secret().to_owned();
    fixture.token_store().save(token).await.unwrap();
    access_token
}

/// `revoke_code` revokes every token issued under a code.
/// [contract:token-store/revokecode/revokes-every-token-issued-under]
pub async fn revoke_code_revokes_every_token_issued_under<F: TokenStoreFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let first = issue_from_code(fixture, &setup, "shared-code", None).await;
    let second = issue_from_code(fixture, &setup, "shared-code", None).await;
    assert!(
        fixture
            .token_store()
            .revoke_code("shared-code", None, None)
            .await
            .unwrap()
    );
    assert!(!access_live(fixture, &first).await);
    assert!(!access_live(fixture, &second).await);
}

/// `revoke_code` answers `false` when no tokens were issued for the code.
/// [contract:token-store/revokecode/returns-false-no-tokens-were]
pub async fn revoke_code_returns_false_no_tokens_were<F: TokenStoreFixture>(fixture: &F) {
    setup(fixture).await;
    assert!(
        !fixture
            .token_store()
            .revoke_code("never-used", None, None)
            .await
            .unwrap()
    );
}

async fn other_client<F: TokenStoreFixture>(fixture: &F) -> Client<F> {
    let other = fixture.make_client(2, GRANT);
    fixture.add_client(&other, None, None).await;
    other
}

/// `revoke_code` revokes nothing for a client other than the one the code's
/// tokens were issued to. Passes without running when
/// [`revoke_code_checks_client`](TokenStoreFixture::revoke_code_checks_client)
/// is `false`.
/// [contract:token-store/revokecode/revokes-nothing-client-other-than]
pub async fn revoke_code_revokes_nothing_client_other_than<F: TokenStoreFixture>(fixture: &F) {
    if !fixture.revoke_code_checks_client() {
        return;
    }
    let setup = setup(fixture).await;
    let other = other_client(fixture).await;
    let access_token = issue_from_code(fixture, &setup, "replayed-code", None).await;
    assert!(
        !fixture
            .token_store()
            .revoke_code("replayed-code", Some(&other), None)
            .await
            .unwrap(),
        "a client that could never have redeemed the code must not revoke what it issued"
    );
    assert!(access_live(fixture, &access_token).await);
}

/// `revoke_code` revokes for the code's own client after another client was
/// refused.
/// [contract:token-store/revokecode/revokes-client-codes-tokens-were]
pub async fn revoke_code_revokes_client_codes_tokens_were<F: TokenStoreFixture>(fixture: &F) {
    if !fixture.revoke_code_checks_client() {
        return;
    }
    let setup = setup(fixture).await;
    let other = other_client(fixture).await;
    let access_token = issue_from_code(fixture, &setup, "replayed-code", None).await;
    let store = fixture.token_store();
    store
        .revoke_code("replayed-code", Some(&other), None)
        .await
        .unwrap();
    assert!(
        store
            .revoke_code("replayed-code", Some(&setup.client), None)
            .await
            .unwrap()
    );
    assert!(!access_live(fixture, &access_token).await);
}

/// `revoke_code` revokes nothing in a rotated family for another client.
/// [contract:token-store/revokecode/revokes-nothing-rotated-family-client]
pub async fn revoke_code_revokes_nothing_rotated_family_client<F: TokenStoreFixture>(fixture: &F) {
    if !fixture.revoke_code_checks_client() {
        return;
    }
    let setup = setup(fixture).await;
    let other = other_client(fixture).await;
    let family = fixture.make_family_id();
    let mut issued = family_member(&setup, &family, after(600));
    issued.token.code = Some("rotated-replayed-code".into());
    fixture
        .token_store()
        .save_refresh_token(issued.clone())
        .await
        .unwrap();
    let rotated = family_member(&setup, &family, after(600));
    rotate_to(fixture, &issued, &rotated).await;
    assert!(
        !fixture
            .token_store()
            .revoke_code("rotated-replayed-code", Some(&other), None)
            .await
            .unwrap()
    );
    assert!(
        is_live(fixture, &rotated).await,
        "the client check comes before any family is revoked: a client that could never have redeemed the code must not end the session rotated from it"
    );
}

/// Names what goes unchecked when
/// [`revoke_code_checks_client`](TokenStoreFixture::revoke_code_checks_client)
/// is `false`: any client that presents a spent code revokes its tokens.
/// [contract:token-store/revokecode/revokecode-ignores-presenting-client-any]
pub async fn revoke_code_ignores_presenting_client_any<F: TokenStoreFixture>(fixture: &F) {
    if !fixture.revoke_code_checks_client() {
        eprintln!(
            "not covered: revoke_code ignores the presenting client, so any client that presents a spent code revokes its tokens"
        );
    }
}

/// `revoke_code` revokes nothing for a verifier hash other than the one the
/// code's tokens were saved with. Passes without running when
/// [`revoke_code_checks_verifier`](TokenStoreFixture::revoke_code_checks_verifier)
/// is `false`.
/// [contract:token-store/revokecode/revokes-nothing-codeverifierhash-other-than]
pub async fn revoke_code_revokes_nothing_code_verifier_hash_other_than<F: TokenStoreFixture>(
    fixture: &F,
) {
    if !fixture.revoke_code_checks_verifier() {
        return;
    }
    let setup = setup(fixture).await;
    let access_token = issue_from_code(fixture, &setup, "bound-code", Some(verifier_hash())).await;
    assert!(
        !fixture
            .token_store()
            .revoke_code("bound-code", Some(&setup.client), Some(&verifier_hash()))
            .await
            .unwrap(),
        "a replay without the verifier that redeemed the code proves nothing, so it must not revoke what the code issued"
    );
    assert!(access_live(fixture, &access_token).await);
}

/// `revoke_code` revokes for the verifier hash the code's tokens were saved
/// with, after another was refused.
/// [contract:token-store/revokecode/revokes-codeverifierhash-codes-tokens-were]
pub async fn revoke_code_revokes_code_verifier_hash_codes_tokens_were<F: TokenStoreFixture>(
    fixture: &F,
) {
    if !fixture.revoke_code_checks_verifier() {
        return;
    }
    let setup = setup(fixture).await;
    let hash = verifier_hash();
    let access_token = issue_from_code(fixture, &setup, "bound-code", Some(hash.clone())).await;
    let store = fixture.token_store();
    store
        .revoke_code("bound-code", Some(&setup.client), Some(&verifier_hash()))
        .await
        .unwrap();
    assert!(
        store
            .revoke_code("bound-code", Some(&setup.client), Some(&hash))
            .await
            .unwrap()
    );
    assert!(!access_live(fixture, &access_token).await);
}

/// `revoke_code` revokes nothing for another client that presents the right
/// verifier hash.
/// [contract:token-store/revokecode/revokes-nothing-another-client-presents]
pub async fn revoke_code_revokes_nothing_another_client_presents<F: TokenStoreFixture>(
    fixture: &F,
) {
    if !fixture.revoke_code_checks_verifier() || !fixture.revoke_code_checks_client() {
        return;
    }
    let setup = setup(fixture).await;
    let other = other_client(fixture).await;
    let hash = verifier_hash();
    let access_token = issue_from_code(fixture, &setup, "bound-code", Some(hash.clone())).await;
    assert!(
        !fixture
            .token_store()
            .revoke_code("bound-code", Some(&other), Some(&hash))
            .await
            .unwrap(),
        "a matching verifier does not lift the client check"
    );
    assert!(access_live(fixture, &access_token).await);
}

/// `revoke_code` revokes nothing for a verifier hash when the code's tokens
/// were saved without one.
/// [contract:token-store/revokecode/revokes-nothing-codeverifierhash-codes-tokens]
pub async fn revoke_code_revokes_nothing_code_verifier_hash_codes_tokens<F: TokenStoreFixture>(
    fixture: &F,
) {
    if !fixture.revoke_code_checks_verifier() {
        return;
    }
    let setup = setup(fixture).await;
    let access_token = issue_from_code(fixture, &setup, "unbound-code", None).await;
    assert!(
        !fixture
            .token_store()
            .revoke_code("unbound-code", Some(&setup.client), Some(&verifier_hash()))
            .await
            .unwrap(),
        "a code redeemed without PKCE binds no verifier, so no verifier a replay presents can match it"
    );
    assert!(access_live(fixture, &access_token).await);
}

/// `revoke_code` revokes a code saved with a verifier hash when none is
/// passed, for a client that authenticated.
/// [contract:token-store/revokecode/revokes-code-saved-codeverifierhash-none]
pub async fn revoke_code_revokes_code_saved_code_verifier_hash_none<F: TokenStoreFixture>(
    fixture: &F,
) {
    if !fixture.revoke_code_checks_verifier() {
        return;
    }
    let setup = setup(fixture).await;
    let access_token = issue_from_code(fixture, &setup, "bound-code", Some(verifier_hash())).await;
    assert!(
        fixture
            .token_store()
            .revoke_code("bound-code", Some(&setup.client), None)
            .await
            .unwrap(),
        "the grant omits the verifier hash for a client that authenticated with its secret, where the client check suffices"
    );
    assert!(!access_live(fixture, &access_token).await);
}

/// `revoke_code` revokes nothing in a rotated family for the wrong verifier
/// hash.
/// [contract:token-store/revokecode/revokes-nothing-rotated-family-codeverifierhash]
pub async fn revoke_code_revokes_nothing_rotated_family_code_verifier_hash<F: TokenStoreFixture>(
    fixture: &F,
) {
    if !fixture.revoke_code_checks_verifier() {
        return;
    }
    let setup = setup(fixture).await;
    let family = fixture.make_family_id();
    let mut issued = family_member(&setup, &family, after(600));
    issued.token.code = Some("rotated-bound-code".into());
    issued.token.code_verifier_hash = Some(verifier_hash());
    fixture
        .token_store()
        .save_refresh_token(issued.clone())
        .await
        .unwrap();
    let rotated = family_member(&setup, &family, after(600));
    rotate_to(fixture, &issued, &rotated).await;
    assert!(
        !fixture
            .token_store()
            .revoke_code(
                "rotated-bound-code",
                Some(&setup.client),
                Some(&verifier_hash())
            )
            .await
            .unwrap()
    );
    assert!(
        is_live(fixture, &rotated).await,
        "the verifier check comes before any family is revoked: a replay without the redeeming verifier must not end the session rotated from the code"
    );
}

/// Names what goes unchecked when
/// [`revoke_code_checks_verifier`](TokenStoreFixture::revoke_code_checks_verifier)
/// is `false`: a replay that names a public client, with any verifier,
/// revokes its spent code's tokens.
/// [contract:token-store/revokecode/revokecode-ignores-presented-verifier-replay]
pub async fn revoke_code_ignores_presented_verifier_replay<F: TokenStoreFixture>(fixture: &F) {
    if !fixture.revoke_code_checks_verifier() {
        eprintln!(
            "not covered: revoke_code ignores the presented verifier, so a replay that names a public client, with any verifier, revokes its spent code's tokens"
        );
    }
}

/// A revoked refresh token stays findable, with its family.
/// [contract:token-store/refresh-token-rotation/keeps-rotated-out-refresh-token]
pub async fn rotation_keeps_rotated_out_refresh_token<F: TokenStoreFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let family = fixture.make_family_id();
    let token = save_member(fixture, &setup, &family).await;
    fixture
        .token_store()
        .revoke(
            token.refresh_token.expose_secret(),
            TokenTypeHint::RefreshToken,
        )
        .await
        .unwrap();
    assert!(
        !refresh_live(fixture, &token).await,
        "a rotated-out token must no longer refresh"
    );
    let tombstone = revoked(fixture, &token).await.expect(
        "a revoked refresh token must stay findable; deleting the row is what turns a replay into an ordinary unknown token",
    );
    assert_eq!(tombstone.family_id.as_deref(), Some(family.as_str()));
}

/// A live refresh token is not reported as revoked.
/// [contract:token-store/refresh-token-rotation/does-not-report-live-refresh]
pub async fn rotation_does_not_report_live_refresh<F: TokenStoreFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let token = save_member(fixture, &setup, &fixture.make_family_id()).await;
    assert!(
        revoked(fixture, &token).await.is_none(),
        "reporting a live token as revoked turns every legitimate refresh into a detected replay"
    );
}

/// `get_revoked_refresh_token` returns nothing for a token never issued.
/// [contract:token-store/refresh-token-rotation/returns-undefined-refresh-token-was]
pub async fn rotation_returns_undefined_refresh_token_was<F: TokenStoreFixture>(fixture: &F) {
    setup(fixture).await;
    assert!(
        fixture
            .token_store()
            .get_revoked_refresh_token("never-issued")
            .await
            .unwrap()
            .is_none()
    );
}

/// `revoke_family` revokes every live member of a family.
/// [contract:token-store/refresh-token-rotation/revokes-every-live-member-replayed]
pub async fn rotation_revokes_every_live_member_replayed<F: TokenStoreFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let family = fixture.make_family_id();
    let first = save_member(fixture, &setup, &family).await;
    let second = save_member(fixture, &setup, &family).await;
    assert!(fixture.token_store().revoke_family(&family).await.unwrap());
    assert!(!refresh_live(fixture, &first).await);
    assert!(!refresh_live(fixture, &second).await);
    assert!(
        !access_live(fixture, second.token.access_token.expose_secret()).await,
        "the family's access tokens die with it; leaving them live keeps the thief's session alive for their remaining lifetime"
    );
}

/// `revoke_family` leaves other families untouched.
/// [contract:token-store/refresh-token-rotation/leaves-other-families-untouched]
pub async fn rotation_leaves_other_families_untouched<F: TokenStoreFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let family = fixture.make_family_id();
    let mine = save_member(fixture, &setup, &family).await;
    let theirs = save_member(fixture, &setup, &fixture.make_family_id()).await;
    fixture.token_store().revoke_family(&family).await.unwrap();
    assert!(!refresh_live(fixture, &mine).await);
    assert!(
        refresh_live(fixture, &theirs).await,
        "one compromised family must not sign every other session out"
    );
}

/// `revoke_family` answers `false` when the family has no live tokens.
/// [contract:token-store/refresh-token-rotation/returns-false-family-has-no]
pub async fn rotation_returns_false_family_has_no<F: TokenStoreFixture>(fixture: &F) {
    setup(fixture).await;
    assert!(
        !fixture
            .token_store()
            .revoke_family(&fixture.make_family_id())
            .await
            .unwrap()
    );
}

/// `rotate` in one call: the parent is spent and stamped, the successor
/// live.
/// [contract:token-store/refresh-token-rotation/rotates-call-parent-spent-stamped]
pub async fn rotation_rotates_call_parent_spent_stamped<F: TokenStoreFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let family = fixture.make_family_id();
    let parent = save_member(fixture, &setup, &family).await;
    let next = family_member(&setup, &family, after(600));
    let before = SystemTime::now();
    let store = fixture.token_store();

    let rotated = store.rotate(&parent, next.clone()).await.unwrap();

    assert_eq!(
        rotated.map(|rotated| rotated.refresh_token.expose_secret().to_owned()),
        Some(next.refresh_token.expose_secret().to_owned())
    );
    assert_eq!(
        store
            .get_refresh_token(next.refresh_token.expose_secret())
            .await
            .unwrap()
            .and_then(|read| read.family_id)
            .as_deref(),
        Some(family.as_str())
    );
    assert!(access_live(fixture, next.token.access_token.expose_secret()).await);
    assert!(!refresh_live(fixture, &parent).await);
    assert!(
        !access_live(fixture, parent.token.access_token.expose_secret()).await,
        "rotation ends the parent's access token"
    );
    let tombstone = revoked(fixture, &parent)
        .await
        .expect("the rotated-out parent should be kept");
    assert_eq!(tombstone.family_id.as_deref(), Some(family.as_str()));
    let slack = Duration::from_secs(1);
    assert!(
        tombstone
            .rotated_at
            .is_some_and(|rotated_at| rotated_at + slack >= before
                && rotated_at <= SystemTime::now() + slack),
        "rotate must stamp rotated_at, or the refresh grant's replay grace and the revocation endpoint's family revocation stop applying"
    );
}

/// `rotate` refuses a refresh token that is no longer live, persisting
/// nothing.
/// [contract:token-store/refresh-token-rotation/refuses-rotate-refresh-token-no]
pub async fn rotation_refuses_rotate_refresh_token_no<F: TokenStoreFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let family = fixture.make_family_id();
    let store = fixture.token_store();
    let parent = save_member(fixture, &setup, &family).await;
    let first = family_member(&setup, &family, after(600));
    let second = family_member(&setup, &family, after(600));
    let revoked_parent = save_member(fixture, &setup, &family).await;
    let third = family_member(&setup, &family, after(600));
    store
        .revoke(
            revoked_parent.refresh_token.expose_secret(),
            TokenTypeHint::RefreshToken,
        )
        .await
        .unwrap();

    assert!(store.rotate(&parent, first).await.unwrap().is_some());
    assert!(
        store
            .rotate(&parent, second.clone())
            .await
            .unwrap()
            .is_none(),
        "a refresh token is claimed once"
    );
    assert!(
        store
            .rotate(&revoked_parent, third.clone())
            .await
            .unwrap()
            .is_none()
    );
    for refused in [&second, &third] {
        assert!(!refresh_live(fixture, refused).await);
        assert!(!access_live(fixture, refused.token.access_token.expose_secret()).await);
        assert!(revoked(fixture, refused).await.is_none());
    }
}

/// A rotated-out token's family is found, so revoking it ends the live
/// successor.
/// [contract:token-store/refresh-token-rotation/finds-rotated-out-tokens-family]
pub async fn rotation_finds_rotated_out_tokens_family<F: TokenStoreFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let family = fixture.make_family_id();
    let rotated_out = save_member(fixture, &setup, &family).await;
    let successor = family_member(&setup, &family, after(600));
    rotate_to(fixture, &rotated_out, &successor).await;
    let unrelated = save_member(fixture, &setup, &fixture.make_family_id()).await;

    let tombstone = revoked(fixture, &rotated_out).await;
    let tombstone = tombstone
        .filter(|tombstone| {
            tombstone.family_id.as_deref() == Some(family.as_str()) && tombstone.rotated_at.is_some()
        })
        .expect(
            "the revocation endpoint finds the family to end from the rotated-out token's record; without its family id and rotated_at, a sign-out racing a refresh leaves the successor live",
        );
    assert_eq!(
        tombstone.token.client.id(),
        setup.client.id(),
        "the endpoint revokes the family only for the client the token was issued to"
    );
    assert!(fixture.token_store().revoke_family(&family).await.unwrap());
    assert!(!refresh_live(fixture, &successor).await);
    assert!(!access_live(fixture, successor.token.access_token.expose_secret()).await);
    assert!(refresh_live(fixture, &unrelated).await);
}

/// `revoke_code` revokes the rotated successors of a replayed code's tokens
/// and leaves other families live.
/// [contract:token-store/refresh-token-rotation/revokes-rotated-successors-replayed-codes]
pub async fn rotation_revokes_rotated_successors_replayed_codes<F: TokenStoreFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let family = fixture.make_family_id();
    let mut issued = family_member(&setup, &family, after(600));
    issued.token.code = Some("rotated-code".into());
    let store = fixture.token_store();
    store.save_refresh_token(issued.clone()).await.unwrap();
    let rotated = family_member(&setup, &family, after(600));
    rotate_to(fixture, &issued, &rotated).await;
    let latest = family_member(&setup, &family, after(600));
    rotate_to(fixture, &rotated, &latest).await;
    let unrelated = save_member(fixture, &setup, &fixture.make_family_id()).await;
    assert!(is_live(fixture, &latest).await);

    assert!(
        store
            .revoke_code("rotated-code", Some(&setup.client), None)
            .await
            .unwrap(),
        "the replay ended a live token, so the grant must report it"
    );
    assert!(
        !refresh_live(fixture, &latest).await,
        "a rotated successor carries no code, so revoking only the rows issued with the code leaves the stolen code's session refreshing; revoke every live member of their families"
    );
    assert!(
        !access_live(fixture, latest.token.access_token.expose_secret()).await,
        "the successor's access token ends with its family"
    );
    assert!(!store.has_live_refresh_token(&family).await.unwrap());
    assert!(
        refresh_live(fixture, &unrelated).await,
        "a replayed code must not end families it did not issue"
    );
}

/// A token revoked other than by rotation has no rotation time.
/// [contract:token-store/refresh-token-rotation/leaves-rotatedat-unset-token-revoked]
pub async fn rotation_leaves_rotated_at_unset_token_revoked<F: TokenStoreFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let token = save_member(fixture, &setup, &fixture.make_family_id()).await;
    fixture
        .token_store()
        .revoke(
            token.refresh_token.expose_secret(),
            TokenTypeHint::RefreshToken,
        )
        .await
        .unwrap();
    assert!(
        revoked(fixture, &token)
            .await
            .and_then(|tombstone| tombstone.rotated_at)
            .is_none(),
        "a revoked token that looks rotated gets the replay grace a signed-out session must never have"
    );
}

/// `has_live_refresh_token` reports whether a family still has a live
/// refresh token.
/// [contract:token-store/refresh-token-rotation/reports-whether-family-still-has]
pub async fn rotation_reports_whether_family_still_has<F: TokenStoreFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let family = fixture.make_family_id();
    let other_family = fixture.make_family_id();
    let store = fixture.token_store();
    let token = save_member(fixture, &setup, &family).await;
    save_member(fixture, &setup, &other_family).await;
    assert!(store.has_live_refresh_token(&family).await.unwrap());
    store
        .revoke(
            token.refresh_token.expose_secret(),
            TokenTypeHint::RefreshToken,
        )
        .await
        .unwrap();
    assert!(
        !store.has_live_refresh_token(&family).await.unwrap(),
        "a family whose last token was revoked has no successor to protect"
    );
    assert!(store.has_live_refresh_token(&other_family).await.unwrap());
    assert!(
        !store
            .has_live_refresh_token(&fixture.make_family_id())
            .await
            .unwrap()
    );
}

/// An expired refresh token does not count as live.
/// [contract:token-store/refresh-token-rotation/does-not-count-expired-refresh]
pub async fn rotation_does_not_count_expired_refresh<F: TokenStoreFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let family = fixture.make_family_id();
    let expired = family_member(&setup, &family, SystemTime::now() - Duration::from_secs(1));
    let store = fixture.token_store();
    store.save_refresh_token(expired).await.unwrap();
    assert!(
        !store.has_live_refresh_token(&family).await.unwrap(),
        "an expired successor cannot be used, so a replay of its predecessor must not be excused as a straggler"
    );
}

async fn rotate_out<F: TokenStoreFixture>(
    fixture: &F,
    setup: &Setup<F>,
    family: &str,
) -> (RefreshToken<Types<F>>, RefreshToken<Types<F>>) {
    let parent = save_member(fixture, setup, family).await;
    let successor = family_member(setup, family, after(600));
    rotate_to(fixture, &parent, &successor).await;
    let tombstone = revoked(fixture, &parent)
        .await
        .filter(|tombstone| {
            tombstone.family_id.as_deref() == Some(family) && tombstone.rotated_at.is_some()
        })
        .expect(
            "a store that judges the replay grace must still return every rotated-out tombstone, with its family and rotated_at; hiding one inside the window hides the family from a sign-out racing the refresh, which then leaves the successor live",
        );
    (tombstone, successor)
}

/// A token inside its replay grace still has its tombstone, so revoking its
/// family ends the successor.
/// [contract:token-store/refresh-token-rotation/returns-tombstone-token-inside-replay]
pub async fn rotation_returns_tombstone_token_inside_replay<F: TokenStoreFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let family = fixture.make_family_id();
    let (tombstone, successor) = rotate_out(fixture, &setup, &family).await;
    let store = fixture.token_store();
    assert!(
        store
            .is_within_replay_grace(&tombstone, Duration::from_secs(60))
            .await
            .unwrap(),
        "a token rotated out a moment ago is inside a 60-second grace"
    );
    assert!(store.revoke_family(&family).await.unwrap());
    assert!(!refresh_live(fixture, &successor).await);
}

/// A rotated-out token is inside a one-second grace, then outside it once
/// the second has passed.
/// [contract:token-store/refresh-token-rotation/judges-rotated-out-token-inside]
pub async fn rotation_judges_rotated_out_token_inside<F: TokenStoreFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let family = fixture.make_family_id();
    let (tombstone, _) = rotate_out(fixture, &setup, &family).await;
    let store = fixture.token_store();
    assert!(
        store
            .is_within_replay_grace(&tombstone, Duration::from_secs(1))
            .await
            .unwrap(),
        "a token rotated out a moment ago is inside a one-second grace"
    );
    super::sleep(Duration::from_millis(1200)).await;
    assert!(
        !store
            .is_within_replay_grace(&tombstone, Duration::from_secs(1))
            .await
            .unwrap(),
        "a grace that answers true regardless of elapsed time excuses every replay while the family is live, which turns reuse detection off"
    );
    assert!(
        store
            .is_within_replay_grace(&tombstone, Duration::from_secs(3600))
            .await
            .unwrap()
    );
}
