//! The `code-exchange` suite (`conformance/contracts/code-exchange.yaml`):
//! [`exchange_code`](udibo_oauth2::services::AuthorizationCodeTokenStore::exchange_code)
//! under concurrent callers, and when its insert fails.
//!
//! `token-store` checks
//! [`revoke_code`](udibo_oauth2::services::AuthorizationCodeTokenStore::revoke_code)
//! for one caller. Each case here asserts the store's end state, the live
//! tokens and whether the code can still be claimed, not only what each call
//! returned. The cases that hold an exchange between its claim and its
//! insert need the store to await [`ClaimBarrier::after_claim`](super::ClaimBarrier::after_claim)
//! there.

use std::pin::pin;
use std::time::{Duration, SystemTime};

use futures_util::future::maybe_done;
use udibo_oauth2::OAuth2Types;
use udibo_oauth2::authorization::IssuedToken;
use udibo_oauth2::crypto::{random_token, sha256_hash};
use udibo_oauth2::error::ErrorCode;
use udibo_oauth2::models::{AuthorizationCode, Token};
use udibo_oauth2::pkce::{generate_code_challenge, generate_code_verifier};
use udibo_oauth2::services::CodeExchange;

use super::grants::{CodeReuses, GrantContext, code_grant, redeem};
use super::{
    AuthorizationCodeFixture, ClaimFixture, ServicesFixture, TokenStoreFixture, barrier_or_skip,
    exchanged_code, finish, race, settled_within,
};

const GRANT: &str = "authorization_code";
const UNHELD: &str = "exchange_code settled without awaiting ClaimBarrier::after_claim; await it in exchange_code between the claim and the insert, or, only if exchange_code never awaits between them, return None from claim_barrier";

/// Expands to one test per `code-exchange` case, in a module named
/// `code_exchange_contract`, against fresh stores from `$fixture`, a
/// [`ClaimFixture`](crate::contract::ClaimFixture) and
/// [`AuthorizationCodeFixture`](crate::contract::AuthorizationCodeFixture)
/// whose token store claims codes from its code store. A second argument,
/// such as `tokio::test`, makes each case an `async fn` under that
/// attribute.
#[macro_export]
macro_rules! run_code_exchange_contract_tests {
    ($fixture:ty $(, $attribute:meta)?) => {
        $crate::__contract_suite!(
            code_exchange_contract,
            code_exchange,
            ($fixture $(, $attribute)?),
            [
                claims_code_saves_token_call,
                keeps_codes_resource_token_saves,
                revokes_token_saved_code_verifier_hash_was,
                keeps_tokens_code_verifier_hash_so_revoke_code,
                revoke_code_ignores_presented_verifier_replay,
                refuses_code_was_already_claimed,
                keys_claim_saved_token_presented,
                gives_concurrent_exchanges_code_exactly,
                revokes_exchanged_token_codes_own,
                leaves_no_live_token_code,
                refuses_second_exchange_starts_first,
                does_not_hold_exchange_another,
                leaves_code_claimable_persists_nothing,
                rolls_claim_back_insert_fails,
                exchanges_code_after_writer_closes,
                hands_code_to_exactly_one_of_n_independent_handles,
                independent_handles_not_covered,
            ]
        );
    };
}

type Types<F> = <F as ServicesFixture>::Types;
type Client<F> = <Types<F> as OAuth2Types>::Client;
type User<F> = <Types<F> as OAuth2Types>::User;

struct Setup<F: ServicesFixture> {
    client: Client<F>,
    user: User<F>,
}

struct Saved<F: ServicesFixture> {
    code: AuthorizationCode<Types<F>>,
    verifier: String,
}

async fn setup<F: ClaimFixture>(fixture: &F) -> Setup<F> {
    let user = fixture.make_user(1);
    let client = fixture.make_client(1, GRANT);
    fixture.add_user(&user, "pw").await;
    fixture.add_client(&client, None, None).await;
    Setup { client, user }
}

async fn new_code<F: ClaimFixture + AuthorizationCodeFixture>(
    fixture: &F,
    setup: &Setup<F>,
) -> Saved<F> {
    let codes = fixture.authorization_code_service();
    let verifier = generate_code_verifier();
    let mut code = AuthorizationCode::new(
        codes
            .generate_code(&setup.client, &setup.user, None)
            .await
            .unwrap(),
        codes
            .expires_at(&setup.client, &setup.user, None)
            .await
            .unwrap(),
        setup.client.clone(),
        setup.user.clone(),
    );
    code.challenge = Some(generate_code_challenge(&verifier));
    code.challenge_method = Some("S256".to_owned());
    Saved { code, verifier }
}

async fn saved_code<F: ClaimFixture + AuthorizationCodeFixture>(
    fixture: &F,
    setup: &Setup<F>,
) -> Saved<F> {
    let saved = new_code(fixture, setup).await;
    fixture
        .authorization_code_service()
        .save(saved.code.clone())
        .await
        .unwrap();
    saved
}

fn token_for<F: ServicesFixture>(setup: &Setup<F>, saved: &Saved<F>) -> Token<Types<F>> {
    let mut token = Token::new(random_token(16), setup.client.clone());
    token.access_token_expires_at = Some(SystemTime::now() + Duration::from_secs(60));
    token.user = Some(setup.user.clone());
    token.code = Some(saved.code.code.clone());
    token.code_verifier_hash = Some(sha256_hash(&saved.verifier));
    token
}

async fn live<F: ClaimFixture>(fixture: &F, tokens: &[&Token<Types<F>>]) -> Vec<String> {
    let mut found = Vec::new();
    for token in tokens {
        let value = token.access_token.expose_secret();
        if fixture
            .token_store()
            .get_token(value)
            .await
            .unwrap()
            .is_some()
        {
            found.push(value.to_owned());
        }
    }
    found
}

fn values<T: OAuth2Types>(tokens: &[&Token<T>]) -> Vec<String> {
    tokens
        .iter()
        .map(|token| token.access_token.expose_secret().to_owned())
        .collect()
}

async fn claimable<F: AuthorizationCodeFixture>(fixture: &F, saved: &Saved<F>) -> bool {
    fixture
        .authorization_code_service()
        .get(saved.code.code.expose_secret())
        .await
        .unwrap()
        .is_some()
}

fn access_of<T: OAuth2Types>(token: Option<&Token<T>>) -> Option<&str> {
    token.map(|token| token.access_token.expose_secret())
}

/// Claims the code and saves its token in one call, findable by the code.
/// [contract:code-exchange/claims-code-saves-token-call]
pub async fn claims_code_saves_token_call<F: ClaimFixture + AuthorizationCodeFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let saved = saved_code(fixture, &setup).await;
    let token = token_for(&setup, &saved);
    let store = fixture.token_store();

    let exchanged = exchanged_code(store, &saved.code, token.clone())
        .await
        .unwrap();

    assert_eq!(
        access_of(exchanged.as_ref()),
        Some(token.access_token.expose_secret())
    );
    assert!(
        !claimable(fixture, &saved).await,
        "an exchanged code must be spent"
    );
    assert!(
        !fixture
            .authorization_code_service()
            .revoke(saved.code.code.expose_secret())
            .await
            .unwrap()
    );
    assert_eq!(live(fixture, &[&token]).await, values(&[&token]));
    assert!(
        store
            .revoke_code(saved.code.code.expose_secret(), Some(&setup.client), None)
            .await
            .unwrap(),
        "revoke_code must find the token exchange_code saved by its code"
    );
    assert!(live(fixture, &[&token]).await.is_empty());
}

/// Keeps the code's resource on the token it saves, when the store backs the
/// code grant with resource indicators.
/// [contract:code-exchange/keeps-codes-resource-token-saves]
pub async fn keeps_codes_resource_token_saves<F: ClaimFixture + AuthorizationCodeFixture>(
    fixture: &F,
) {
    let Some(resource) = TokenStoreFixture::supported_refresh_resource(fixture) else {
        return;
    };
    let setup = setup(fixture).await;
    let mut saved = new_code(fixture, &setup).await;
    saved.code.resource = Some(resource.clone());
    fixture
        .authorization_code_service()
        .save(saved.code.clone())
        .await
        .unwrap();
    let mut token = token_for(&setup, &saved);
    token.resource = Some(resource.clone());
    let store = fixture.token_store();

    let exchanged = exchanged_code(store, &saved.code, token.clone())
        .await
        .unwrap();

    assert_eq!(
        exchanged.and_then(|token| token.resource).as_deref(),
        Some(resource.as_str())
    );
    assert_eq!(
        store
            .get_token(token.access_token.expose_secret())
            .await
            .unwrap()
            .and_then(|token| token.resource)
            .as_deref(),
        Some(resource.as_str()),
        "a store must retain the binding, not just return its input"
    );
}

/// Revokes the token it saved for the code verifier hash it was saved with.
/// [contract:code-exchange/revokes-token-saved-codeverifierhash-was]
pub async fn revokes_token_saved_code_verifier_hash_was<
    F: ClaimFixture + AuthorizationCodeFixture,
>(
    fixture: &F,
) {
    let setup = setup(fixture).await;
    let saved = saved_code(fixture, &setup).await;
    let token = token_for(&setup, &saved);
    let store = fixture.token_store();
    exchanged_code(store, &saved.code, token.clone())
        .await
        .unwrap();

    assert!(
        store
            .revoke_code(
                saved.code.code.expose_secret(),
                Some(&setup.client),
                token.code_verifier_hash.as_deref(),
            )
            .await
            .unwrap(),
        "exchange_code must persist code_verifier_hash with the token, or a replay with the redeeming verifier cannot revoke it"
    );
    assert!(live(fixture, &[&token]).await.is_empty());
}

/// Keeps the token's code verifier hash, so `revoke_code` refuses another
/// verifier and revokes for its own.
/// [contract:code-exchange/keeps-tokens-codeverifierhash-so-revokecode]
pub async fn keeps_tokens_code_verifier_hash_so_revoke_code<
    F: ClaimFixture + AuthorizationCodeFixture,
>(
    fixture: &F,
) {
    if !fixture.revoke_code_checks_verifier() {
        return;
    }
    let setup = setup(fixture).await;
    let saved = saved_code(fixture, &setup).await;
    let token = token_for(&setup, &saved);
    let store = fixture.token_store();
    exchanged_code(store, &saved.code, token.clone())
        .await
        .unwrap();
    let code = saved.code.code.expose_secret();

    assert!(
        !store
            .revoke_code(
                code,
                Some(&setup.client),
                Some(&sha256_hash(&generate_code_verifier())),
            )
            .await
            .unwrap(),
        "a replay that does not present the redeeming verifier must revoke nothing"
    );
    assert_eq!(live(fixture, &[&token]).await, values(&[&token]));
    assert!(
        store
            .revoke_code(
                code,
                Some(&setup.client),
                token.code_verifier_hash.as_deref()
            )
            .await
            .unwrap(),
        "exchange_code must persist code_verifier_hash with the token, or a replay with the redeeming verifier cannot revoke it"
    );
    assert!(live(fixture, &[&token]).await.is_empty());
}

/// Names what goes unchecked when
/// [`revoke_code_checks_verifier`](TokenStoreFixture::revoke_code_checks_verifier)
/// is `false`: a replay that names a public client, with any verifier,
/// revokes the token `exchange_code` saved.
/// [contract:code-exchange/revokecode-ignores-presented-verifier-replay]
pub async fn revoke_code_ignores_presented_verifier_replay<
    F: ClaimFixture + AuthorizationCodeFixture,
>(
    fixture: &F,
) {
    if !fixture.revoke_code_checks_verifier() {
        eprintln!(
            "not covered: revoke_code ignores the presented verifier, so a replay that names a public client, with any verifier, revokes the token exchange_code saved"
        );
    }
}

/// Refuses a code that was already claimed or never stored, persisting
/// nothing.
/// [contract:code-exchange/refuses-code-was-already-claimed]
pub async fn refuses_code_was_already_claimed<F: ClaimFixture + AuthorizationCodeFixture>(
    fixture: &F,
) {
    let setup = setup(fixture).await;
    let claimed = saved_code(fixture, &setup).await;
    fixture
        .authorization_code_service()
        .revoke(claimed.code.code.expose_secret())
        .await
        .unwrap();
    let after_claim = token_for(&setup, &claimed);
    let unknown = new_code(fixture, &setup).await;
    let for_unknown = token_for(&setup, &unknown);
    let store = fixture.token_store();

    assert!(
        exchanged_code(store, &claimed.code, after_claim.clone())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        exchanged_code(store, &unknown.code, for_unknown.clone())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        live(fixture, &[&after_claim, &for_unknown])
            .await
            .is_empty()
    );
}

/// Keys the claim and the saved token on the presented code, not the
/// record's.
/// [contract:code-exchange/keys-claim-saved-token-presented]
pub async fn keys_claim_saved_token_presented<F: ClaimFixture + AuthorizationCodeFixture>(
    fixture: &F,
) {
    let setup = setup(fixture).await;
    let presented = saved_code(fixture, &setup).await;
    let other = saved_code(fixture, &setup).await;
    let token = token_for(&setup, &presented);
    let mut record = presented.code.clone();
    record.code = other.code.code.clone();
    let store = fixture.token_store();

    let exchange = store
        .exchange_code(
            presented.code.code.expose_secret(),
            &record,
            IssuedToken::Access(token),
        )
        .await
        .unwrap();

    assert!(
        matches!(exchange, CodeExchange::Exchanged(_)),
        "{exchange:?}"
    );
    assert!(
        !claimable(fixture, &presented).await,
        "the presented code is spent"
    );
    assert!(
        claimable(fixture, &other).await,
        "a code the record names but nobody presented stays claimable"
    );
    assert!(
        store
            .revoke_code(
                presented.code.code.expose_secret(),
                Some(&setup.client),
                None
            )
            .await
            .unwrap(),
        "revoke_code must find the token by the presented code"
    );
}

/// Gives concurrent exchanges of one code exactly one token.
/// [contract:code-exchange/gives-concurrent-exchanges-code-exactly]
pub async fn gives_concurrent_exchanges_code_exactly<F: ClaimFixture + AuthorizationCodeFixture>(
    fixture: &F,
) {
    let setup = setup(fixture).await;
    let saved = saved_code(fixture, &setup).await;
    let tokens: Vec<_> = (0..super::CONCURRENT_CALLERS)
        .map(|_| token_for(&setup, &saved))
        .collect();
    let store = fixture.token_store();

    let results = race(|caller| exchanged_code(store, &saved.code, tokens[caller].clone())).await;

    assert!(
        results.iter().all(Result::is_ok),
        "a losing exchange_code must answer Claimed, not refuse or fail: {results:?}"
    );
    assert_eq!(
        results
            .into_iter()
            .filter(|result| matches!(result, Ok(Some(_))))
            .count(),
        1,
        "exchange_code must claim its code once, however many callers race"
    );
    let all: Vec<_> = tokens.iter().collect();
    assert_eq!(live(fixture, &all).await.len(), 1);
}

/// Revokes the exchanged token when the code's own client replays it
/// through the grant.
/// [contract:code-exchange/revokes-exchanged-token-codes-own]
pub async fn revokes_exchanged_token_codes_own<F: ClaimFixture + AuthorizationCodeFixture>(
    fixture: &F,
) {
    let setup = setup(fixture).await;
    let saved = saved_code(fixture, &setup).await;
    let reuses = CodeReuses::default();
    let grant = code_grant::<F>(&reuses);
    let context = GrantContext::new(fixture, None);
    let code = saved.code.code.expose_secret();
    let issued = redeem(&grant, &context, &setup.client, code, &saved.verifier)
        .await
        .unwrap();

    let replay = redeem(&grant, &context, &setup.client, code, &saved.verifier).await;

    assert_eq!(replay.unwrap_err().code(), ErrorCode::InvalidGrant);
    assert!(live(fixture, &[&issued]).await.is_empty());
    assert_eq!(reuses.count(), 1);
}

/// Leaves no live token when the code is replayed through the grant while
/// its exchange is in flight.
/// [contract:code-exchange/leaves-no-live-token-code]
pub async fn leaves_no_live_token_code<F: ClaimFixture + AuthorizationCodeFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let saved = saved_code(fixture, &setup).await;
    let reuses = CodeReuses::default();
    let grant = code_grant::<F>(&reuses);
    let context = GrantContext::new(fixture, None);
    let code = saved.code.code.expose_secret();

    let mut first = pin!(maybe_done(redeem(
        &grant,
        &context,
        &setup.client,
        code,
        &saved.verifier
    )));
    let mut replay = pin!(maybe_done(redeem(
        &grant,
        &context,
        &setup.client,
        code,
        &saved.verifier
    )));
    if let Some(barrier) = fixture.claim_barrier() {
        let hold = barrier.arm();
        hold.until_held(first.as_mut(), UNHELD).await;
        settled_within(replay.as_mut(), fixture.blocked_after()).await;
        hold.release();
    }
    finish(first.as_mut(), replay.as_mut()).await;

    let outcomes = [
        first.as_mut().take_output().unwrap(),
        replay.as_mut().take_output().unwrap(),
    ];
    let issued: Vec<_> = outcomes
        .iter()
        .filter_map(|outcome| outcome.as_ref().ok())
        .collect();
    let refused: Vec<_> = outcomes
        .iter()
        .filter_map(|outcome| outcome.as_ref().err())
        .map(udibo_oauth2::error::OAuth2Error::code)
        .collect();
    assert_eq!(issued.len(), 1, "{outcomes:?}");
    assert_eq!(refused, [ErrorCode::InvalidGrant]);
    assert!(
        live(fixture, &issued).await.is_empty(),
        "a replay that lands while the exchange is between its claim and its insert must still leave no live token issued from the code: revoke_code has to see the token, or the replay has to wait for the exchange and lose the claim"
    );
    assert_eq!(reuses.count(), 1);
}

/// Refuses a second exchange that starts while the first is held after its
/// claim.
/// [contract:code-exchange/refuses-second-exchange-starts-first]
pub async fn refuses_second_exchange_starts_first<F: ClaimFixture + AuthorizationCodeFixture>(
    fixture: &F,
) {
    let Some(barrier) = barrier_or_skip(
        fixture,
        "a second exchange_code that starts while the first is held after its claim",
    ) else {
        return;
    };
    let setup = setup(fixture).await;
    let saved = saved_code(fixture, &setup).await;
    let first = token_for(&setup, &saved);
    let second = token_for(&setup, &saved);
    let store = fixture.token_store();

    let hold = barrier.arm();
    let mut held = pin!(maybe_done(exchanged_code(
        store,
        &saved.code,
        first.clone()
    )));
    hold.until_held(held.as_mut(), UNHELD).await;
    let mut racing = pin!(maybe_done(exchanged_code(
        store,
        &saved.code,
        second.clone()
    )));
    settled_within(racing.as_mut(), fixture.blocked_after()).await;
    hold.release();
    finish(held.as_mut(), racing.as_mut()).await;

    let held = held.as_mut().take_output().unwrap().unwrap();
    let racing = racing.as_mut().take_output().unwrap().unwrap();
    assert_eq!(
        access_of(held.as_ref()),
        Some(first.access_token.expose_secret())
    );
    assert!(racing.is_none());
    assert_eq!(live(fixture, &[&first, &second]).await, values(&[&first]));
}

/// Does not hold an exchange of another code behind a held one.
/// [contract:code-exchange/does-not-hold-exchange-another]
pub async fn does_not_hold_exchange_another<F: ClaimFixture + AuthorizationCodeFixture>(
    fixture: &F,
) {
    let Some(barrier) = barrier_or_skip(
        fixture,
        "an exchange of another code while one exchange is held after its claim",
    ) else {
        return;
    };
    let setup = setup(fixture).await;
    let saved = saved_code(fixture, &setup).await;
    let token = token_for(&setup, &saved);
    let other_code = saved_code(fixture, &setup).await;
    let other_token = token_for(&setup, &other_code);
    let store = fixture.token_store();

    let hold = barrier.arm();
    let mut exchange = pin!(maybe_done(exchanged_code(
        store,
        &saved.code,
        token.clone()
    )));
    hold.until_held(exchange.as_mut(), UNHELD).await;
    let mut other = pin!(maybe_done(exchanged_code(
        store,
        &other_code.code,
        other_token.clone()
    )));
    let settled = settled_within(other.as_mut(), Duration::from_secs(5)).await;
    hold.release();
    finish(exchange.as_mut(), other.as_mut()).await;

    assert!(
        settled,
        "the code lock must be keyed by code, so one login's exchange never waits on another's"
    );
    let other = other.as_mut().take_output().unwrap().unwrap();
    let exchange = exchange.as_mut().take_output().unwrap().unwrap();
    assert_eq!(
        access_of(other.as_ref()),
        Some(other_token.access_token.expose_secret())
    );
    assert_eq!(
        access_of(exchange.as_ref()),
        Some(token.access_token.expose_secret())
    );
}

/// Leaves the code claimable and persists nothing when the token cannot be
/// persisted. A Rust token cannot fail to serialize, so the insert fails
/// through the barrier, without a hold.
/// [contract:code-exchange/leaves-code-claimable-persists-nothing]
pub async fn leaves_code_claimable_persists_nothing<F: ClaimFixture + AuthorizationCodeFixture>(
    fixture: &F,
) {
    let Some(barrier) =
        barrier_or_skip(fixture, "an exchange_code whose token cannot be persisted")
    else {
        return;
    };
    let setup = setup(fixture).await;
    let saved = saved_code(fixture, &setup).await;
    let unpersistable = token_for(&setup, &saved);
    let store = fixture.token_store();

    barrier.arm().fail();
    let outcome = exchanged_code(store, &saved.code, unpersistable.clone()).await;

    assert!(
        !matches!(outcome, Ok(Some(_))),
        "an exchange whose insert failed must not return a token"
    );
    assert!(
        claimable(fixture, &saved).await,
        "a failed exchange must not spend its code"
    );
    assert!(live(fixture, &[&unpersistable]).await.is_empty());
    let retry = token_for(&setup, &saved);
    assert_eq!(
        access_of(
            exchanged_code(store, &saved.code, retry.clone())
                .await
                .unwrap()
                .as_ref()
        ),
        Some(retry.access_token.expose_secret())
    );
}

/// Rolls the claim back when the insert fails after it.
/// [contract:code-exchange/rolls-claim-back-insert-fails]
pub async fn rolls_claim_back_insert_fails<F: ClaimFixture + AuthorizationCodeFixture>(
    fixture: &F,
) {
    let Some(barrier) = barrier_or_skip(
        fixture,
        "an exchange_code whose insert fails after its claim",
    ) else {
        return;
    };
    let setup = setup(fixture).await;
    let saved = saved_code(fixture, &setup).await;
    let token = token_for(&setup, &saved);
    let store = fixture.token_store();

    let hold = barrier.arm();
    let mut exchange = pin!(maybe_done(exchanged_code(
        store,
        &saved.code,
        token.clone()
    )));
    hold.until_held(exchange.as_mut(), UNHELD).await;
    hold.fail();
    exchange.as_mut().await;
    let outcome = exchange.as_mut().take_output().unwrap();

    assert!(
        !matches!(outcome, Ok(Some(_))),
        "an exchange whose insert failed must not return a token"
    );
    assert!(
        claimable(fixture, &saved).await,
        "the claim and the insert are one step: a failed insert must leave the code claimable"
    );
    assert!(live(fixture, &[&token]).await.is_empty());
    let retry = token_for(&setup, &saved);
    assert_eq!(
        access_of(
            exchanged_code(store, &saved.code, retry.clone())
                .await
                .unwrap()
                .as_ref()
        ),
        Some(retry.access_token.expose_secret()),
        "a failed exchange must release the code"
    );
}

const NO_CODE_STORE: &str =
    "a StoreHandle for the code-exchange suite must offer authorization_code_service";

async fn code_saved_through_closed_handle<F: ClaimFixture + AuthorizationCodeFixture>(
    fixture: &F,
    setup: &Setup<F>,
) -> Option<Saved<F>> {
    let writer = fixture.open_handle().await?;
    let saved = new_code(fixture, setup).await;
    let stored = match writer.authorization_code_service() {
        Some(codes) => Some(codes.save(saved.code.clone()).await),
        None => None,
    };
    writer.close().await;
    stored.expect(NO_CODE_STORE).unwrap();
    Some(saved)
}

/// Exchanges a code saved through one handle after that handle closes, so
/// the worker answering the token request redeems what another worker
/// saved.
/// [contract:code-exchange/independent-handles/exchanges-code-after-writer-closes]
pub async fn exchanges_code_after_writer_closes<F: ClaimFixture + AuthorizationCodeFixture>(
    fixture: &F,
) {
    let setup = setup(fixture).await;
    let Some(saved) = code_saved_through_closed_handle(fixture, &setup).await else {
        return;
    };
    let token = token_for(&setup, &saved);
    let reader = fixture.open_handle().await.unwrap();
    let exchanged = exchanged_code(reader.token_store(), &saved.code, token.clone()).await;
    reader.close().await;
    let exchanged = exchanged.unwrap();
    assert!(
        exchanged.is_some(),
        "a code must outlive the worker connection that saved it"
    );
    assert_eq!(live(fixture, &[&token]).await, values(&[&token]));
}

/// Hands a code to exactly one of [`CONCURRENT_CALLERS`](super::CONCURRENT_CALLERS)
/// independent handles exchanging it at once. Every handle is opened before
/// any exchange starts, and the exchanges run as concurrent futures on the
/// case's own executor.
/// [contract:code-exchange/independent-handles/hands-code-exactly-n-handles]
pub async fn hands_code_to_exactly_one_of_n_independent_handles<
    F: ClaimFixture + AuthorizationCodeFixture,
>(
    fixture: &F,
) {
    let setup = setup(fixture).await;
    let Some(saved) = code_saved_through_closed_handle(fixture, &setup).await else {
        return;
    };
    let tokens: Vec<_> = (0..super::CONCURRENT_CALLERS)
        .map(|_| token_for(&setup, &saved))
        .collect();
    let mut handles = Vec::with_capacity(super::CONCURRENT_CALLERS);
    for _ in 0..super::CONCURRENT_CALLERS {
        handles.push(fixture.open_handle().await.unwrap());
    }
    let results = race(|caller| {
        exchanged_code(
            handles[caller].token_store(),
            &saved.code,
            tokens[caller].clone(),
        )
    })
    .await;
    super::close_handles(handles).await;
    assert!(
        results.iter().all(Result::is_ok),
        "a losing exchange_code must answer Claimed, not refuse or fail: {results:?}"
    );
    let winners: Vec<String> = results
        .into_iter()
        .filter_map(|result| result.ok().flatten())
        .map(|token| token.access_token.expose_secret().to_owned())
        .collect();
    assert_eq!(
        winners.len(),
        1,
        "workers with their own connections exchanging one code at once must not each receive a token"
    );
    let all: Vec<_> = tokens.iter().collect();
    assert_eq!(live(fixture, &all).await, winners);
    assert!(!claimable(fixture, &saved).await);
}

/// Names what goes unchecked when the fixture opens no independent handles:
/// a code's survival and single redemption across workers.
/// [contract:code-exchange/independent-handles-not-covered]
pub async fn independent_handles_not_covered<F: ClaimFixture + AuthorizationCodeFixture>(
    fixture: &F,
) {
    if fixture.open_handle().await.is_none() {
        eprintln!(
            "not covered: independent handles, so a code's survival and single redemption across workers is unchecked"
        );
    }
}
