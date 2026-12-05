//! The `token-exchange` suite (`conformance/contracts/token-exchange.yaml`):
//! a [`TokenStore`](udibo_oauth2::services::TokenStore) keeps the actor chain
//! and exchange link of a token issued by token exchange (RFC 8693), and
//! revoking a subject token ends every token exchanged from it.

use std::time::{Duration, SystemTime};

use udibo_oauth2::OAuth2Types;
use udibo_oauth2::crypto::{random_token, sha256_hash};
use udibo_oauth2::models::{ActorClaim, Client as _, Token};
use udibo_oauth2::services::TokenTypeHint;

use super::TokenStoreFixture;

/// Expands to one test per `token-exchange` case, in a module named
/// `token_exchange_contract`, against fresh stores from `$fixture`, a
/// [`TokenStoreFixture`](crate::contract::TokenStoreFixture). A second
/// argument, such as `tokio::test`, makes each case an `async fn` under that
/// attribute.
#[macro_export]
macro_rules! run_token_exchange_contract_tests {
    ($fixture:ty $(, $attribute:meta)?) => {
        $crate::__contract_suite!(
            token_exchange_contract,
            token_exchange,
            ($fixture $(, $attribute)?),
            [
                round_trips_nested_actor_chain,
                leaves_token_saved_without_actor,
                ends_exchanged_tokens_recursively_subject,
                keeps_subject_exchanged_token_revoked,
            ]
        );
    };
}

type Types<F> = <F as super::ServicesFixture>::Types;
type Client<F> = <Types<F> as OAuth2Types>::Client;
type User<F> = <Types<F> as OAuth2Types>::User;

struct Setup<F: TokenStoreFixture> {
    user: User<F>,
    subject_client: Client<F>,
    agent_client: Client<F>,
}

async fn setup<F: TokenStoreFixture>(fixture: &F) -> Setup<F> {
    let user = fixture.make_user(1);
    let subject_client = fixture.make_client(1, "urn:ietf:params:oauth:grant-type:token-exchange");
    let agent_client = fixture.make_client(2, "urn:ietf:params:oauth:grant-type:token-exchange");
    fixture.add_user(&user, "password").await;
    fixture
        .add_client(&subject_client, Some("subject-secret"), None)
        .await;
    fixture
        .add_client(&agent_client, Some("agent-secret"), None)
        .await;
    Setup {
        user,
        subject_client,
        agent_client,
    }
}

async fn save<F: TokenStoreFixture>(
    fixture: &F,
    setup: &Setup<F>,
    client: &Client<F>,
    exchange: Option<(ActorClaim, &str)>,
) -> String {
    let access_token = random_token(16);
    let mut token = Token::new(access_token.as_str(), client.clone());
    token.user = Some(setup.user.clone());
    token.access_token_expires_at = Some(SystemTime::now() + Duration::from_secs(3600));
    if let Some((actor, subject)) = exchange {
        token.actor = Some(actor);
        token.exchanged_from = Some(sha256_hash(subject));
    }
    fixture.token_store().save(token).await.unwrap();
    access_token
}

fn actor<F: TokenStoreFixture>(setup: &Setup<F>) -> ActorClaim {
    let id = setup.agent_client.id().to_owned();
    ActorClaim {
        sub: id.clone(),
        client_id: id,
        act: None,
    }
}

async fn read<F: TokenStoreFixture>(fixture: &F, access_token: &str) -> Option<Token<Types<F>>> {
    fixture.token_store().get_token(access_token).await.unwrap()
}

/// A nested actor chain and the exchange link round-trip.
/// [contract:token-exchange/round-trips-nested-actor-chain]
pub async fn round_trips_nested_actor_chain<F: TokenStoreFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let subject = save(fixture, &setup, &setup.subject_client, None).await;
    let mut chain = actor(&setup);
    chain.act = Some(Box::new(ActorClaim {
        sub: "earlier".to_owned(),
        client_id: "earlier-client".to_owned(),
        act: None,
    }));
    let exchanged = save(
        fixture,
        &setup,
        &setup.agent_client,
        Some((chain.clone(), &subject)),
    )
    .await;
    let read = read(fixture, &exchanged)
        .await
        .expect("the exchanged token should be found");
    assert_eq!(read.actor, Some(chain));
    assert_eq!(read.exchanged_from, Some(sha256_hash(&subject)));
}

/// A token saved without an actor reads back without one.
/// [contract:token-exchange/leaves-token-saved-without-actor]
pub async fn leaves_token_saved_without_actor<F: TokenStoreFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let subject = save(fixture, &setup, &setup.subject_client, None).await;
    let read = read(fixture, &subject)
        .await
        .expect("the subject token should be found");
    assert!(read.actor.is_none());
    assert!(read.exchanged_from.is_none());
}

/// Revoking the subject ends the tokens exchanged from it, recursively.
/// [contract:token-exchange/ends-exchanged-tokens-recursively-subject]
pub async fn ends_exchanged_tokens_recursively_subject<F: TokenStoreFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let agent = &setup.agent_client;
    let subject = save(fixture, &setup, &setup.subject_client, None).await;
    let child = save(fixture, &setup, agent, Some((actor(&setup), &subject))).await;
    let grandchild = save(fixture, &setup, agent, Some((actor(&setup), &child))).await;
    let great_grandchild = save(fixture, &setup, agent, Some((actor(&setup), &grandchild))).await;

    fixture
        .token_store()
        .revoke(&subject, TokenTypeHint::AccessToken)
        .await
        .unwrap();

    for token in [&child, &grandchild, &great_grandchild] {
        assert!(read(fixture, token).await.is_none());
    }
}

/// Revoking an exchanged token keeps the subject.
/// [contract:token-exchange/keeps-subject-exchanged-token-revoked]
pub async fn keeps_subject_exchanged_token_revoked<F: TokenStoreFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let subject = save(fixture, &setup, &setup.subject_client, None).await;
    let child = save(
        fixture,
        &setup,
        &setup.agent_client,
        Some((actor(&setup), &subject)),
    )
    .await;

    fixture
        .token_store()
        .revoke(&child, TokenTypeHint::AccessToken)
        .await
        .unwrap();

    assert!(read(fixture, &child).await.is_none());
    assert_eq!(
        read(fixture, &subject)
            .await
            .map(|token| token.access_token.expose_secret().to_owned()),
        Some(subject)
    );
}
