//! The `token-rotation` suite (`conformance/contracts/token-rotation.yaml`):
//! [`rotate`](udibo_oauth2::services::RefreshTokenStore::rotate) under
//! concurrent callers, against family, code and user revocation, and when
//! its insert fails.
//!
//! `token-store` checks rotation for one caller. The cases that hold a
//! rotation between its claim and its insert need the store to await
//! [`ClaimBarrier::after_claim`](super::ClaimBarrier::after_claim) there;
//! without one, the revocation cases run as overlapping calls.

use std::future::Future;
use std::pin::pin;
use std::time::{Duration, SystemTime};

use futures_util::future::maybe_done;
use udibo_oauth2::OAuth2Types;
use udibo_oauth2::crypto::random_token;
use udibo_oauth2::error::{ErrorCode, OAuth2Error, ServiceError};
use udibo_oauth2::models::{RefreshToken, Token};
use udibo_oauth2::services::TokenTypeHint;

use super::grants::{GrantContext, Reuses, refresh, refresh_grant};
use super::{
    ClaimBarrier, ClaimFixture, ServicesFixture, barrier_or_skip, finish, race, settled_within,
};

const GRANT: &str = "refresh_token";
const UNHELD: &str = "rotate settled without awaiting ClaimBarrier::after_claim; await it in rotate between the claim and the insert, or, only if rotate never awaits between them, return None from claim_barrier";

/// Expands to one test per `token-rotation` case, in a module named
/// `token_rotation_contract`, against fresh stores from `$fixture`, a
/// [`ClaimFixture`](crate::contract::ClaimFixture). A second argument, such
/// as `tokio::test`, makes each case an `async fn` under that attribute.
#[macro_export]
macro_rules! run_token_rotation_contract_tests {
    ($fixture:ty $(, $attribute:meta)?) => {
        $crate::__contract_suite!(
            token_rotation_contract,
            token_rotation,
            ($fixture $(, $attribute)?),
            [
                refuses_rotate_member_family_revoked,
                leaves_no_live_member_family,
                leaves_no_live_member_code,
                leaves_no_live_member_users,
                leaves_no_live_member_revoke,
                revokes_successor_rotation_committed_before,
                gives_concurrent_rotations_refresh_token,
                refuses_second_rotation_starts_first,
                answers_refresh_loses_claim_concurrent,
                answers_replay_arrives_rotation_held,
                does_not_hold_rotation_another,
                leaves_parent_live_persists_nothing,
                rolls_claim_back_insert_fails,
                rotates_token_after_writer_closes,
                one_successor_across_n_independent_handles,
                independent_handles_not_covered,
            ]
        );
    };
}

type Types<F> = <F as ServicesFixture>::Types;
type Client<F> = <Types<F> as OAuth2Types>::Client;
type User<F> = <Types<F> as OAuth2Types>::User;
type Member<F> = RefreshToken<Types<F>>;
type Rotated<F> = Result<Option<Member<F>>, ServiceError>;

struct Setup<F: ServicesFixture> {
    client: Client<F>,
    user: User<F>,
}

async fn setup<F: ClaimFixture>(fixture: &F) -> Setup<F> {
    let user = fixture.make_user(1);
    let client = fixture.make_client(1, GRANT);
    fixture.add_user(&user, "pw").await;
    fixture.add_client(&client, None, None).await;
    Setup { client, user }
}

fn member<F: ServicesFixture>(setup: &Setup<F>, family_id: &str) -> Member<F> {
    let now = SystemTime::now();
    let mut token = Token::new(random_token(16), setup.client.clone());
    token.access_token_expires_at = Some(now + Duration::from_secs(60));
    token.user = Some(setup.user.clone());
    let mut member = RefreshToken::new(token, random_token(16));
    member.refresh_token_expires_at = Some(now + Duration::from_secs(600));
    member.family_id = Some(family_id.to_owned());
    member.family_created_at = Some(now - Duration::from_secs(60));
    member
}

async fn saved_member<F: ClaimFixture>(
    fixture: &F,
    setup: &Setup<F>,
    family_id: &str,
) -> Member<F> {
    let member = member(setup, family_id);
    fixture
        .token_store()
        .save_refresh_token(member.clone())
        .await
        .unwrap();
    member
}

async fn live<F: ClaimFixture>(fixture: &F, members: &[&Member<F>]) -> Vec<String> {
    let store = fixture.token_store();
    let mut found = Vec::new();
    for member in members {
        let refresh = member.refresh_token.expose_secret();
        if store.get_refresh_token(refresh).await.unwrap().is_some()
            || store
                .get_token(member.token.access_token.expose_secret())
                .await
                .unwrap()
                .is_some()
        {
            found.push(refresh.to_owned());
        }
    }
    found
}

fn refresh_of<T: OAuth2Types>(member: Option<&RefreshToken<T>>) -> Option<&str> {
    member.map(|member| member.refresh_token.expose_secret())
}

async fn parent_live<F: ClaimFixture>(fixture: &F, parent: &Member<F>) -> bool {
    fixture
        .token_store()
        .get_refresh_token(parent.refresh_token.expose_secret())
        .await
        .unwrap()
        .is_some()
}

/// Rotates `current` to `next` while `during` runs: held after the claim
/// while `during` gets its turn, when the store has a barrier, or
/// overlapping otherwise.
async fn while_rotating<F: ClaimFixture, T>(
    fixture: &F,
    current: &Member<F>,
    next: &Member<F>,
    during: impl Future<Output = T>,
) -> (Rotated<F>, T) {
    let mut rotation = pin!(maybe_done(
        fixture.token_store().rotate(current, next.clone())
    ));
    let mut other = pin!(maybe_done(during));
    if let Some(barrier) = fixture.claim_barrier() {
        let hold = barrier.arm();
        hold.until_held(rotation.as_mut(), UNHELD).await;
        settled_within(other.as_mut(), fixture.blocked_after()).await;
        hold.release();
    }
    finish(rotation.as_mut(), other.as_mut()).await;
    (
        rotation.as_mut().take_output().unwrap(),
        other.as_mut().take_output().unwrap(),
    )
}

fn assert_successor_or_none<F: ServicesFixture>(rotated: Rotated<F>, next: &Member<F>) {
    let rotated = rotated.unwrap();
    let value = refresh_of(rotated.as_ref());
    assert!(
        value.is_none() || value == Some(next.refresh_token.expose_secret()),
        "rotate must return its successor or None"
    );
}

/// Refuses to rotate a member of a family revoked before it began.
/// [contract:token-rotation/refuses-rotate-member-family-revoked]
pub async fn refuses_rotate_member_family_revoked<F: ClaimFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let family = fixture.make_family_id();
    let parent = saved_member(fixture, &setup, &family).await;
    let next = member(&setup, &family);
    let store = fixture.token_store();
    store.revoke_family(&family).await.unwrap();

    assert!(store.rotate(&parent, next.clone()).await.unwrap().is_none());
    assert!(
        live(fixture, &[&parent, &next]).await.is_empty(),
        "a rotation that starts after its family was revoked must not give the family a live member again"
    );
}

/// Leaves no live member when the family is revoked while a rotation is in
/// flight.
/// [contract:token-rotation/leaves-no-live-member-family]
pub async fn leaves_no_live_member_family<F: ClaimFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let family = fixture.make_family_id();
    let parent = saved_member(fixture, &setup, &family).await;
    let next = member(&setup, &family);

    let (rotated, revoked) = while_rotating(
        fixture,
        &parent,
        &next,
        fixture.token_store().revoke_family(&family),
    )
    .await;

    revoked.unwrap();
    assert_successor_or_none::<F>(rotated, &next);
    assert!(
        live(fixture, &[&parent, &next]).await.is_empty(),
        "revoke_family must wait for a rotation holding the family, or the successor that rotation commits afterwards stays live in a family the server revoked"
    );
}

/// Leaves no live member when the code that issued the family is replayed
/// while a rotation is in flight.
/// [contract:token-rotation/leaves-no-live-member-code]
pub async fn leaves_no_live_member_code<F: ClaimFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let family = fixture.make_family_id();
    let code = "replayed-while-rotating";
    let mut parent = member(&setup, &family);
    parent.token.code = Some(code.into());
    fixture
        .token_store()
        .save_refresh_token(parent.clone())
        .await
        .unwrap();
    let next = member(&setup, &family);

    let (rotated, revoked) = while_rotating(
        fixture,
        &parent,
        &next,
        fixture
            .token_store()
            .revoke_code(code, Some(&setup.client), None),
    )
    .await;

    revoked.unwrap();
    assert_successor_or_none::<F>(rotated, &next);
    assert!(
        live(fixture, &[&parent, &next]).await.is_empty(),
        "revoke_code must revoke the code's families as revoke_family does, waiting for a rotation holding one, or the successor that rotation commits afterwards stays live after the code's replay"
    );
}

/// Leaves no live member when the user's tokens are revoked while a rotation
/// is in flight.
/// [contract:token-rotation/leaves-no-live-member-users]
pub async fn leaves_no_live_member_users<F: ClaimFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let family = fixture.make_family_id();
    let parent = saved_member(fixture, &setup, &family).await;
    let next = member(&setup, &family);
    let user_id = fixture.user_id(&setup.user);

    let (rotated, revoked) = while_rotating(
        fixture,
        &parent,
        &next,
        fixture.token_store().revoke_by_user(&user_id),
    )
    .await;

    revoked.unwrap();
    assert_successor_or_none::<F>(rotated, &next);
    assert!(
        live(fixture, &[&parent, &next]).await.is_empty(),
        "revoke_by_user must revoke each of the user's families as revoke_family does, waiting for a rotation holding one, or the successor that rotation commits afterwards stays live after the user's tokens were revoked"
    );
}

/// Leaves no live member when the rotated-out token is revoked while its
/// rotation is in flight.
/// [contract:token-rotation/leaves-no-live-member-revoke]
pub async fn leaves_no_live_member_revoke<F: ClaimFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let family = fixture.make_family_id();
    let parent = saved_member(fixture, &setup, &family).await;
    let next = member(&setup, &family);
    let store = fixture.token_store();
    let value = parent.refresh_token.expose_secret().to_owned();

    let (rotated, revoked) = while_rotating(fixture, &parent, &next, async {
        if store.revoke(&value, TokenTypeHint::RefreshToken).await? {
            return Ok(());
        }
        let tombstone = store.get_revoked_refresh_token(&value).await?;
        if let Some(RefreshToken {
            rotated_at: Some(_),
            family_id: Some(family_id),
            ..
        }) = tombstone
        {
            store.revoke_family(&family_id).await?;
        }
        Ok::<(), ServiceError>(())
    })
    .await;

    revoked.unwrap();
    assert_successor_or_none::<F>(rotated, &next);
    assert!(
        live(fixture, &[&parent, &next]).await.is_empty(),
        "revoke must either remove the token before a rotation claims it or answer false once the rotation's tombstone, with rotated_at and its family, is visible to get_revoked_refresh_token, or the revocation endpoint cannot reach the family and the successor stays live after the sign-out"
    );
}

/// Revokes the successor of a rotation that committed before the family was
/// revoked.
/// [contract:token-rotation/revokes-successor-rotation-committed-before]
pub async fn revokes_successor_rotation_committed_before<F: ClaimFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let family = fixture.make_family_id();
    let parent = saved_member(fixture, &setup, &family).await;
    let next = member(&setup, &family);
    let store = fixture.token_store();
    let rotated = store.rotate(&parent, next.clone()).await.unwrap();
    assert_eq!(
        refresh_of(rotated.as_ref()),
        Some(next.refresh_token.expose_secret())
    );

    assert!(store.revoke_family(&family).await.unwrap());
    assert!(live(fixture, &[&parent, &next]).await.is_empty());
}

/// Gives concurrent rotations of one refresh token exactly one successor.
/// [contract:token-rotation/gives-concurrent-rotations-refresh-token]
pub async fn gives_concurrent_rotations_refresh_token<F: ClaimFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let family = fixture.make_family_id();
    let parent = saved_member(fixture, &setup, &family).await;
    let successors: Vec<_> = (0..super::CONCURRENT_CALLERS)
        .map(|_| member(&setup, &family))
        .collect();
    let store = fixture.token_store();

    let results = race(|caller| store.rotate(&parent, successors[caller].clone())).await;

    assert_eq!(
        results
            .into_iter()
            .filter(|result| matches!(result, Ok(Some(_))))
            .count(),
        1,
        "rotate must claim its parent once, however many callers race"
    );
    let mut all = vec![&parent];
    all.extend(successors.iter());
    assert_eq!(live(fixture, &all).await.len(), 1);
}

/// Refuses a second rotation that starts while the first is held after its
/// claim.
/// [contract:token-rotation/refuses-second-rotation-starts-first]
pub async fn refuses_second_rotation_starts_first<F: ClaimFixture>(fixture: &F) {
    if barrier_or_skip(
        fixture,
        "a second rotate that starts while the first is held after its claim",
    )
    .is_none()
    {
        return;
    }
    let setup = setup(fixture).await;
    let family = fixture.make_family_id();
    let parent = saved_member(fixture, &setup, &family).await;
    let first = member(&setup, &family);
    let second = member(&setup, &family);

    let (held, racing) = while_rotating(
        fixture,
        &parent,
        &first,
        fixture.token_store().rotate(&parent, second.clone()),
    )
    .await;

    assert_eq!(
        refresh_of(held.unwrap().as_ref()),
        Some(first.refresh_token.expose_secret())
    );
    assert!(racing.unwrap().is_none());
    assert_eq!(
        live(fixture, &[&parent, &first, &second]).await,
        [first.refresh_token.expose_secret()]
    );
}

/// The values in `refresh_tokens` that are live refresh tokens, in order.
async fn live_of<F: ClaimFixture>(fixture: &F, refresh_tokens: &[String]) -> Vec<String> {
    let store = fixture.token_store();
    let mut found = Vec::new();
    for value in refresh_tokens {
        if store.get_refresh_token(value).await.unwrap().is_some() {
            found.push(value.clone());
        }
    }
    found
}

fn assert_invalid_grant<T: OAuth2Types>(outcome: Result<RefreshToken<T>, OAuth2Error>) {
    match outcome {
        Err(error) => assert_eq!(error.code(), ErrorCode::InvalidGrant, "{error}"),
        Ok(issued) => panic!(
            "expected invalid_grant, got the refresh token {}",
            issued.refresh_token.expose_secret()
        ),
    }
}

/// Answers a refresh that loses the claim to a concurrent one with
/// `invalid_grant`, keeping the winner's successor.
/// [contract:token-rotation/answers-refresh-loses-claim-concurrent]
pub async fn answers_refresh_loses_claim_concurrent<F: ClaimFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let family = fixture.make_family_id();
    let parent = saved_member(fixture, &setup, &family).await;
    let before_rotate = ClaimBarrier::new();
    let context = GrantContext::new(fixture, Some(before_rotate.clone()));
    let reuses = Reuses::default();
    let grant = refresh_grant::<F>(&reuses);
    let value = parent.refresh_token.expose_secret();

    let hold = before_rotate.arm();
    let mut first = pin!(maybe_done(refresh(&grant, &context, &setup.client, value)));
    hold.until_held(
        first.as_mut(),
        "the refresh grant settled without calling rotate",
    )
    .await;
    let second = refresh(&grant, &context, &setup.client, value)
        .await
        .unwrap();
    hold.release();
    first.as_mut().await;

    assert_invalid_grant::<Types<F>>(first.as_mut().take_output().unwrap());
    assert!(
        reuses.families().is_empty(),
        "losing the claim is a race, not a replay of a rotated-out token"
    );
    let mut candidates = vec![value.to_owned()];
    candidates.extend(context.issued());
    assert_eq!(
        live_of(fixture, &candidates).await,
        [second.refresh_token.expose_secret()]
    );
}

/// Answers a replay that arrives while a rotation is held after its claim
/// with `invalid_grant`, without revoking the family.
/// [contract:token-rotation/answers-replay-arrives-rotation-held]
pub async fn answers_replay_arrives_rotation_held<F: ClaimFixture>(fixture: &F) {
    let Some(barrier) = barrier_or_skip(
        fixture,
        "a replay that arrives while a rotation is held after its claim",
    ) else {
        return;
    };
    let setup = setup(fixture).await;
    let family = fixture.make_family_id();
    let parent = saved_member(fixture, &setup, &family).await;
    let context = GrantContext::new(fixture, None);
    let reuses = Reuses::default();
    let grant = refresh_grant::<F>(&reuses);
    let value = parent.refresh_token.expose_secret();

    let hold = barrier.arm();
    let mut first = pin!(maybe_done(refresh(&grant, &context, &setup.client, value)));
    hold.until_held(first.as_mut(), UNHELD).await;
    let mut replay = pin!(maybe_done(refresh(&grant, &context, &setup.client, value)));
    settled_within(replay.as_mut(), fixture.blocked_after()).await;
    hold.release();
    finish(first.as_mut(), replay.as_mut()).await;

    let first = first.as_mut().take_output().unwrap().unwrap();
    assert_invalid_grant::<Types<F>>(replay.as_mut().take_output().unwrap());
    assert!(
        reuses.families().is_empty(),
        "a replay inside the claim-to-insert gap found no live successor and was taken for theft"
    );
    let mut candidates = vec![value.to_owned()];
    candidates.extend(context.issued());
    assert_eq!(
        live_of(fixture, &candidates).await,
        [first.refresh_token.expose_secret()]
    );
}

/// Does not hold a rotation in another family behind a held one.
/// [contract:token-rotation/does-not-hold-rotation-another]
pub async fn does_not_hold_rotation_another<F: ClaimFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let family = fixture.make_family_id();
    let other_family = fixture.make_family_id();
    let parent = saved_member(fixture, &setup, &family).await;
    let next = member(&setup, &family);
    let other_parent = saved_member(fixture, &setup, &other_family).await;
    let other_next = member(&setup, &other_family);
    let store = fixture.token_store();

    let mut rotation = pin!(maybe_done(store.rotate(&parent, next.clone())));
    let mut other = pin!(maybe_done(store.rotate(&other_parent, other_next.clone())));
    if let Some(barrier) = fixture.claim_barrier() {
        let hold = barrier.arm();
        hold.until_held(rotation.as_mut(), UNHELD).await;
        let settled = settled_within(other.as_mut(), Duration::from_secs(5)).await;
        hold.release();
        assert!(
            settled,
            "the family lock must be keyed by family, so one login's rotation never waits on another's"
        );
    }
    finish(rotation.as_mut(), other.as_mut()).await;

    let other = other.as_mut().take_output().unwrap().unwrap();
    let rotation = rotation.as_mut().take_output().unwrap().unwrap();
    assert_eq!(
        refresh_of(other.as_ref()),
        Some(other_next.refresh_token.expose_secret())
    );
    assert_eq!(
        refresh_of(rotation.as_ref()),
        Some(next.refresh_token.expose_secret())
    );
}

/// Leaves the parent live and persists nothing when the successor cannot be
/// persisted. A Rust token cannot fail to serialize, so the insert fails
/// through the barrier, without a hold.
/// [contract:token-rotation/leaves-parent-live-persists-nothing]
pub async fn leaves_parent_live_persists_nothing<F: ClaimFixture>(fixture: &F) {
    let Some(barrier) = barrier_or_skip(fixture, "a rotate whose successor cannot be persisted")
    else {
        return;
    };
    let setup = setup(fixture).await;
    let family = fixture.make_family_id();
    let parent = saved_member(fixture, &setup, &family).await;
    let unpersistable = member(&setup, &family);
    let store = fixture.token_store();

    barrier.arm().fail();
    let outcome = store.rotate(&parent, unpersistable.clone()).await;

    assert!(
        !matches!(outcome, Ok(Some(_))),
        "a rotation whose insert failed must not return a successor"
    );
    assert!(
        parent_live(fixture, &parent).await,
        "a failed rotation must not spend its parent"
    );
    assert!(live(fixture, &[&unpersistable]).await.is_empty());
    let retry = member(&setup, &family);
    assert_eq!(
        refresh_of(store.rotate(&parent, retry.clone()).await.unwrap().as_ref()),
        Some(retry.refresh_token.expose_secret())
    );
}

/// Rolls the claim back when the insert fails after it.
/// [contract:token-rotation/rolls-claim-back-insert-fails]
pub async fn rolls_claim_back_insert_fails<F: ClaimFixture>(fixture: &F) {
    let Some(barrier) = barrier_or_skip(fixture, "a rotate whose insert fails after its claim")
    else {
        return;
    };
    let setup = setup(fixture).await;
    let family = fixture.make_family_id();
    let parent = saved_member(fixture, &setup, &family).await;
    let next = member(&setup, &family);
    let store = fixture.token_store();

    let hold = barrier.arm();
    let mut rotation = pin!(maybe_done(store.rotate(&parent, next.clone())));
    hold.until_held(rotation.as_mut(), UNHELD).await;
    hold.fail();
    rotation.as_mut().await;
    let outcome = rotation.as_mut().take_output().unwrap();

    assert!(
        !matches!(outcome, Ok(Some(_))),
        "a rotation whose insert failed must not return a successor"
    );
    assert!(
        parent_live(fixture, &parent).await,
        "the claim and the insert are one step: a failed insert must leave the parent live"
    );
    assert!(live(fixture, &[&next]).await.is_empty());
    assert!(
        store
            .get_revoked_refresh_token(next.refresh_token.expose_secret())
            .await
            .unwrap()
            .is_none()
    );
    let retry = member(&setup, &family);
    assert_eq!(
        refresh_of(store.rotate(&parent, retry.clone()).await.unwrap().as_ref()),
        Some(retry.refresh_token.expose_secret()),
        "a failed rotation must release the family"
    );
}

async fn saved_through_closed_handle<F: ClaimFixture>(
    fixture: &F,
    setup: &Setup<F>,
    family_id: &str,
) -> Option<Member<F>> {
    let writer = fixture.open_handle().await?;
    let member = member(setup, family_id);
    let saved = writer
        .token_store()
        .save_refresh_token(member.clone())
        .await;
    writer.close().await;
    saved.unwrap();
    Some(member)
}

/// Rotates a refresh token saved through one handle after that handle
/// closes, so the worker answering a refresh rotates what another worker
/// saved.
/// [contract:token-rotation/independent-handles/rotates-token-after-writer-closes]
pub async fn rotates_token_after_writer_closes<F: ClaimFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let family = fixture.make_family_id();
    let Some(parent) = saved_through_closed_handle(fixture, &setup, &family).await else {
        return;
    };
    let successor = member(&setup, &family);
    let reader = fixture.open_handle().await.unwrap();
    let rotated = reader
        .token_store()
        .rotate(&parent, successor.clone())
        .await;
    reader.close().await;
    let rotated = rotated.unwrap();
    assert_eq!(
        refresh_of(rotated.as_ref()),
        Some(successor.refresh_token.expose_secret()),
        "a refresh token must outlive the worker connection that saved it"
    );
    assert!(!parent_live(fixture, &parent).await);
}

/// Gives a refresh token exactly one successor across
/// [`CONCURRENT_CALLERS`](super::CONCURRENT_CALLERS) independent handles
/// rotating it at once.
/// [contract:token-rotation/independent-handles/one-successor-n-handles]
pub async fn one_successor_across_n_independent_handles<F: ClaimFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let family = fixture.make_family_id();
    let Some(parent) = saved_through_closed_handle(fixture, &setup, &family).await else {
        return;
    };
    let successors: Vec<_> = (0..super::CONCURRENT_CALLERS)
        .map(|_| member(&setup, &family))
        .collect();
    let mut handles = Vec::with_capacity(super::CONCURRENT_CALLERS);
    for _ in 0..super::CONCURRENT_CALLERS {
        handles.push(fixture.open_handle().await.unwrap());
    }
    let results = race(|caller| {
        handles[caller]
            .token_store()
            .rotate(&parent, successors[caller].clone())
    })
    .await;
    super::close_handles(handles).await;
    assert_eq!(
        results
            .into_iter()
            .filter(|result| matches!(result, Ok(Some(_))))
            .count(),
        1,
        "workers with their own connections rotating one refresh token at once must not each mint a successor"
    );
    let mut all = vec![&parent];
    all.extend(successors.iter());
    assert_eq!(live(fixture, &all).await.len(), 1);
}

/// Names what goes unchecked when the fixture opens no independent handles:
/// a refresh token's survival and single rotation across workers.
/// [contract:token-rotation/independent-handles-not-covered]
pub async fn independent_handles_not_covered<F: ClaimFixture>(fixture: &F) {
    if fixture.open_handle().await.is_none() {
        eprintln!(
            "not covered: independent handles, so a refresh token's survival and single rotation across workers is unchecked"
        );
    }
}
