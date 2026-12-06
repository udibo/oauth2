//! The `device-code-exchange` suite
//! (`conformance/contracts/device-code-exchange.yaml`):
//! [`exchange_device_code`](udibo_oauth2::services::DeviceCodeTokenStore::exchange_device_code)
//! under concurrent callers, and when its insert fails (RFC 8628 section
//! 3.5).
//!
//! The cases that hold an exchange between its claim and its insert need the
//! store to await [`ClaimBarrier::after_claim`](super::ClaimBarrier::after_claim)
//! there.

use std::pin::pin;
use std::time::{Duration, SystemTime};

use futures_util::future::maybe_done;
use udibo_oauth2::OAuth2Types;
use udibo_oauth2::authorization::IssuedToken;
use udibo_oauth2::crypto::random_token;
use udibo_oauth2::models::{DeviceAuthorization, Token};
use udibo_oauth2::services::{CodeExchange, DeviceAuthorizationKey, DeviceAuthorizationService};

use super::{
    ClaimFixture, DeviceAuthorizationFixture, ServicesFixture, barrier_or_skip,
    exchanged_device_code, finish, race, settled_within,
};

const GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
const UNHELD: &str = "exchange_device_code settled without awaiting ClaimBarrier::after_claim; await it between the claim and the insert, or, only if it never awaits between them, return None from claim_barrier";

/// Expands to one test per `device-code-exchange` case, in a module named
/// `device_code_exchange_contract`, against fresh stores from `$fixture`, a
/// [`ClaimFixture`](crate::contract::ClaimFixture) and
/// [`DeviceAuthorizationFixture`](crate::contract::DeviceAuthorizationFixture)
/// whose token store claims from its device authorization store. A second
/// argument, such as `tokio::test`, makes each case an `async fn` under that
/// attribute.
#[macro_export]
macro_rules! run_device_code_exchange_contract_tests {
    ($fixture:ty $(, $attribute:meta)?) => {
        $crate::__contract_suite!(
            device_code_exchange_contract,
            device_code_exchange,
            ($fixture $(, $attribute)?),
            [
                claims_authorization_both_codes_saves,
                refuses_authorization_was_already_claimed,
                keys_claim_presented_device_code,
                persists_exactly_token_n_concurrent,
                refuses_second_exchange_starts_first,
                leaves_authorization_claimable_persists_nothing,
                rolls_claim_back_insert_fails,
                exchanges_authorization_after_writer_closes,
                hands_authorization_to_exactly_one_of_n_independent_handles,
                independent_handles_not_covered,
            ]
        );
    };
}

type Types<F> = <F as ServicesFixture>::Types;
type Client<F> = <Types<F> as OAuth2Types>::Client;
type User<F> = <Types<F> as OAuth2Types>::User;
type Authorization<F> = DeviceAuthorization<Types<F>>;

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

async fn approved<F: ClaimFixture + DeviceAuthorizationFixture>(
    fixture: &F,
    setup: &Setup<F>,
) -> Authorization<F> {
    approved_in(fixture.device_authorization_service(), setup).await
}

async fn approved_in<F: ServicesFixture>(
    devices: &dyn DeviceAuthorizationService<Types<F>>,
    setup: &Setup<F>,
) -> Authorization<F> {
    let authorization = DeviceAuthorization::new(
        devices
            .generate_device_code(&setup.client, None)
            .await
            .unwrap(),
        devices
            .generate_user_code(&setup.client, None)
            .await
            .unwrap(),
        devices.expires_at(&setup.client, None).await.unwrap(),
        setup.client.clone(),
        devices.interval(),
    );
    devices.save(authorization.clone()).await.unwrap();
    let by_user_code = devices
        .get_by_user_code(authorization.user_code.expose_secret())
        .await
        .unwrap()
        .expect("get_by_user_code should resolve what was saved");
    devices
        .approve(
            DeviceAuthorizationKey::of(&by_user_code),
            setup.user.clone(),
            None,
        )
        .await
        .unwrap();
    let mut by_device_code = devices
        .get_by_device_code(authorization.device_code.expose_secret())
        .await
        .unwrap()
        .expect("get_by_device_code should resolve what was saved");
    by_device_code.user_code = authorization.user_code;
    by_device_code
}

fn token_for<F: ServicesFixture>(setup: &Setup<F>) -> Token<Types<F>> {
    let mut token = Token::new(random_token(16), setup.client.clone());
    token.access_token_expires_at = Some(SystemTime::now() + Duration::from_secs(60));
    token.user = Some(setup.user.clone());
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

async fn claimable<F: DeviceAuthorizationFixture>(
    fixture: &F,
    authorization: &Authorization<F>,
) -> bool {
    fixture
        .device_authorization_service()
        .get_by_device_code(authorization.device_code.expose_secret())
        .await
        .unwrap()
        .is_some()
}

fn access_of<T: OAuth2Types>(token: Option<&Token<T>>) -> Option<&str> {
    token.map(|token| token.access_token.expose_secret())
}

/// Claims the authorization by both codes and saves its token in one call.
/// [contract:device-code-exchange/claims-authorization-both-codes-saves]
pub async fn claims_authorization_both_codes_saves<F: ClaimFixture + DeviceAuthorizationFixture>(
    fixture: &F,
) {
    let setup = setup(fixture).await;
    let authorization = approved(fixture, &setup).await;
    let token = token_for(&setup);
    let devices = fixture.device_authorization_service();

    let exchanged = exchanged_device_code(fixture.token_store(), &authorization, token.clone())
        .await
        .unwrap();

    assert_eq!(
        access_of(exchanged.as_ref()),
        Some(token.access_token.expose_secret())
    );
    assert_eq!(
        live(fixture, &[&token]).await,
        [token.access_token.expose_secret()]
    );
    assert!(
        devices
            .get_by_device_code(authorization.device_code.expose_secret())
            .await
            .unwrap()
            .is_none(),
        "an exchanged device code must be spent"
    );
    assert!(
        devices
            .get_by_user_code(authorization.user_code.expose_secret())
            .await
            .unwrap()
            .is_none(),
        "an exchanged authorization must not resolve by its user code"
    );
    assert!(
        !devices
            .revoke(DeviceAuthorizationKey::of(&authorization))
            .await
            .unwrap()
    );
}

/// Refuses an authorization that was already claimed, persisting nothing.
/// [contract:device-code-exchange/refuses-authorization-was-already-claimed]
pub async fn refuses_authorization_was_already_claimed<
    F: ClaimFixture + DeviceAuthorizationFixture,
>(
    fixture: &F,
) {
    let setup = setup(fixture).await;
    let authorization = approved(fixture, &setup).await;
    assert!(
        fixture
            .device_authorization_service()
            .revoke(DeviceAuthorizationKey::of(&authorization))
            .await
            .unwrap()
    );
    let token = token_for(&setup);

    assert!(
        exchanged_device_code(fixture.token_store(), &authorization, token.clone())
            .await
            .unwrap()
            .is_none()
    );
    assert!(live(fixture, &[&token]).await.is_empty());
}

/// Keys the claim on the presented device code, not the record's.
/// [contract:device-code-exchange/keys-claim-presented-device-code]
pub async fn keys_claim_presented_device_code<F: ClaimFixture + DeviceAuthorizationFixture>(
    fixture: &F,
) {
    let setup = setup(fixture).await;
    let presented = approved(fixture, &setup).await;
    let other = approved(fixture, &setup).await;
    let mut record = presented.clone();
    record.device_code = other.device_code.clone();

    let exchange = fixture
        .token_store()
        .exchange_device_code(
            presented.device_code.expose_secret(),
            &record,
            IssuedToken::Access(token_for(&setup)),
        )
        .await
        .unwrap();

    assert!(
        matches!(exchange, CodeExchange::Exchanged(_)),
        "{exchange:?}"
    );
    assert!(
        !claimable(fixture, &presented).await,
        "the presented device code is spent"
    );
    assert!(
        claimable(fixture, &other).await,
        "a device code the record names but nobody presented stays claimable"
    );
}

/// Persists exactly one token for concurrent exchanges of one device code.
/// [contract:device-code-exchange/persists-exactly-token-n-concurrent]
pub async fn persists_exactly_token_n_concurrent<F: ClaimFixture + DeviceAuthorizationFixture>(
    fixture: &F,
) {
    let setup = setup(fixture).await;
    let authorization = approved(fixture, &setup).await;
    let tokens: Vec<_> = (0..super::CONCURRENT_CALLERS)
        .map(|_| token_for(&setup))
        .collect();
    let store = fixture.token_store();

    let results =
        race(|caller| exchanged_device_code(store, &authorization, tokens[caller].clone())).await;

    assert!(
        results.iter().all(Result::is_ok),
        "a losing exchange_device_code must answer Claimed, not refuse or fail: {results:?}"
    );
    assert_eq!(
        results
            .into_iter()
            .filter(|result| matches!(result, Ok(Some(_))))
            .count(),
        1,
        "exchange_device_code must claim its authorization once"
    );
    let all: Vec<_> = tokens.iter().collect();
    assert_eq!(
        live(fixture, &all).await.len(),
        1,
        "a losing exchange must persist nothing: a token saved before the claim is decided stays live for a device that was refused"
    );
}

/// Refuses a second exchange that starts while the first is held after its
/// claim.
/// [contract:device-code-exchange/refuses-second-exchange-starts-first]
pub async fn refuses_second_exchange_starts_first<F: ClaimFixture + DeviceAuthorizationFixture>(
    fixture: &F,
) {
    let Some(barrier) = barrier_or_skip(
        fixture,
        "a second exchange_device_code that starts while the first is held after its claim",
    ) else {
        return;
    };
    let setup = setup(fixture).await;
    let authorization = approved(fixture, &setup).await;
    let first = token_for(&setup);
    let second = token_for(&setup);
    let store = fixture.token_store();

    let hold = barrier.arm();
    let mut held = pin!(maybe_done(exchanged_device_code(
        store,
        &authorization,
        first.clone()
    )));
    hold.until_held(held.as_mut(), UNHELD).await;
    let mut racing = pin!(maybe_done(exchanged_device_code(
        store,
        &authorization,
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
    assert_eq!(
        live(fixture, &[&first, &second]).await,
        [first.access_token.expose_secret()]
    );
}

/// Leaves the authorization claimable and persists nothing when the token
/// cannot be persisted. A Rust token cannot fail to serialize, so the insert
/// fails through the barrier, without a hold.
/// [contract:device-code-exchange/leaves-authorization-claimable-persists-nothing]
pub async fn leaves_authorization_claimable_persists_nothing<
    F: ClaimFixture + DeviceAuthorizationFixture,
>(
    fixture: &F,
) {
    let Some(barrier) = barrier_or_skip(
        fixture,
        "an exchange_device_code whose token cannot be persisted",
    ) else {
        return;
    };
    let setup = setup(fixture).await;
    let authorization = approved(fixture, &setup).await;
    let unpersistable = token_for(&setup);
    let store = fixture.token_store();

    barrier.arm().fail();
    let outcome = exchanged_device_code(store, &authorization, unpersistable.clone()).await;

    assert!(
        !matches!(outcome, Ok(Some(_))),
        "an exchange whose insert failed must not return a token"
    );
    assert!(
        claimable(fixture, &authorization).await,
        "a failed exchange must not spend the user's approval"
    );
    assert!(live(fixture, &[&unpersistable]).await.is_empty());
    let retry = token_for(&setup);
    assert_eq!(
        access_of(
            exchanged_device_code(store, &authorization, retry.clone())
                .await
                .unwrap()
                .as_ref()
        ),
        Some(retry.access_token.expose_secret())
    );
}

/// Rolls the claim back when the insert fails after it.
/// [contract:device-code-exchange/rolls-claim-back-insert-fails]
pub async fn rolls_claim_back_insert_fails<F: ClaimFixture + DeviceAuthorizationFixture>(
    fixture: &F,
) {
    let Some(barrier) = barrier_or_skip(
        fixture,
        "an exchange_device_code whose insert fails after its claim",
    ) else {
        return;
    };
    let setup = setup(fixture).await;
    let authorization = approved(fixture, &setup).await;
    let token = token_for(&setup);
    let store = fixture.token_store();

    let hold = barrier.arm();
    let mut call = pin!(maybe_done(exchanged_device_code(
        store,
        &authorization,
        token.clone()
    )));
    hold.until_held(call.as_mut(), UNHELD).await;
    hold.fail();
    call.as_mut().await;
    let outcome = call.as_mut().take_output().unwrap();

    assert!(
        !matches!(outcome, Ok(Some(_))),
        "an exchange whose insert failed must not return a token"
    );
    assert!(
        claimable(fixture, &authorization).await,
        "the claim and the insert are one step: a failed insert must leave the authorization claimable"
    );
    assert!(live(fixture, &[&token]).await.is_empty());
    let retry = token_for(&setup);
    assert_eq!(
        access_of(
            exchanged_device_code(store, &authorization, retry.clone())
                .await
                .unwrap()
                .as_ref()
        ),
        Some(retry.access_token.expose_secret())
    );
}

const NO_DEVICE_STORE: &str =
    "a StoreHandle for the device-code-exchange suite must offer device_authorization_service";

async fn approved_through_closed_handle<F: ClaimFixture + DeviceAuthorizationFixture>(
    fixture: &F,
    setup: &Setup<F>,
) -> Option<Authorization<F>> {
    let writer = fixture.open_handle().await?;
    let Some(devices) = writer.device_authorization_service() else {
        writer.close().await;
        panic!("{NO_DEVICE_STORE}");
    };
    let authorization = approved_in::<F>(devices, setup).await;
    writer.close().await;
    Some(authorization)
}

/// Exchanges an authorization approved through one handle after that handle
/// closes, so the worker answering the poll redeems what another worker
/// approved.
/// [contract:device-code-exchange/independent-handles/exchanges-authorization-after-writer-closes]
pub async fn exchanges_authorization_after_writer_closes<
    F: ClaimFixture + DeviceAuthorizationFixture,
>(
    fixture: &F,
) {
    let setup = setup(fixture).await;
    let Some(authorization) = approved_through_closed_handle(fixture, &setup).await else {
        return;
    };
    let token = token_for(&setup);
    let reader = fixture.open_handle().await.unwrap();
    let exchanged =
        exchanged_device_code(reader.token_store(), &authorization, token.clone()).await;
    reader.close().await;
    let exchanged = exchanged.unwrap();
    assert!(
        exchanged.is_some(),
        "an approval must outlive the worker connection that saved it"
    );
    assert_eq!(live(fixture, &[&token]).await.len(), 1);
}

/// Hands an authorization to exactly one of
/// [`CONCURRENT_CALLERS`](super::CONCURRENT_CALLERS) independent handles
/// exchanging it at once.
/// [contract:device-code-exchange/independent-handles/hands-authorization-exactly-n-handles]
pub async fn hands_authorization_to_exactly_one_of_n_independent_handles<
    F: ClaimFixture + DeviceAuthorizationFixture,
>(
    fixture: &F,
) {
    let setup = setup(fixture).await;
    let Some(authorization) = approved_through_closed_handle(fixture, &setup).await else {
        return;
    };
    let tokens: Vec<_> = (0..super::CONCURRENT_CALLERS)
        .map(|_| token_for(&setup))
        .collect();
    let mut handles = Vec::with_capacity(super::CONCURRENT_CALLERS);
    for _ in 0..super::CONCURRENT_CALLERS {
        handles.push(fixture.open_handle().await.unwrap());
    }
    let results = race(|caller| {
        exchanged_device_code(
            handles[caller].token_store(),
            &authorization,
            tokens[caller].clone(),
        )
    })
    .await;
    super::close_handles(handles).await;
    assert!(
        results.iter().all(Result::is_ok),
        "a losing exchange_device_code must answer Claimed, not refuse or fail: {results:?}"
    );
    let winners: Vec<String> = results
        .into_iter()
        .filter_map(|result| result.ok().flatten())
        .map(|token| token.access_token.expose_secret().to_owned())
        .collect();
    assert_eq!(
        winners.len(),
        1,
        "workers with their own connections polling one device code at once must not each receive a token"
    );
    let all: Vec<_> = tokens.iter().collect();
    assert_eq!(live(fixture, &all).await, winners);
    assert!(!claimable(fixture, &authorization).await);
}

/// Names what goes unchecked when the fixture opens no independent handles:
/// an authorization's survival and single redemption across workers.
/// [contract:device-code-exchange/independent-handles-not-covered]
pub async fn independent_handles_not_covered<F: ClaimFixture + DeviceAuthorizationFixture>(
    fixture: &F,
) {
    if fixture.open_handle().await.is_none() {
        eprintln!(
            "not covered: independent handles, so an authorization's survival and single redemption across workers is unchecked"
        );
    }
}
