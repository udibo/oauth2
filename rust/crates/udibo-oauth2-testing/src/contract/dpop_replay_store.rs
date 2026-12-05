//! The `dpop-replay-store` suite (`conformance/contracts/dpop-replay-store.yaml`):
//! a [`DpopReplayStore`](udibo_oauth2::dpop::DpopReplayStore) spends each key
//! once until its record expires, even under concurrent spends.

use std::time::{Duration, SystemTime};

use super::{DpopReplayStoreFixture, race};

/// Expands to one test per `dpop-replay-store` case, in a module named
/// `dpop_replay_store_contract`, against a fresh store from `$fixture`, a
/// [`DpopReplayStoreFixture`](crate::contract::DpopReplayStoreFixture). A
/// second argument, such as `tokio::test`, makes each case an `async fn`
/// under that attribute.
#[macro_export]
macro_rules! run_dpop_replay_store_contract_tests {
    ($fixture:ty $(, $attribute:meta)?) => {
        $crate::__contract_suite!(
            dpop_replay_store_contract,
            dpop_replay_store,
            ($fixture $(, $attribute)?),
            [
                spends_key_once,
                spends_distinct_keys_independently,
                lets_exactly_one_concurrent_spend_of_key_succeed,
                spends_key_again_once_record_expired,
            ]
        );
    };
}

fn later<F: DpopReplayStoreFixture>(fixture: &F) -> SystemTime {
    fixture.now() + Duration::from_secs(60)
}

/// Spends a key once.
/// [contract:dpop-replay-store/spends-key-once]
pub async fn spends_key_once<F: DpopReplayStoreFixture>(fixture: &F) {
    let store = fixture.replay_store();
    assert!(store.spend("jkt:jti-1", later(fixture)).await.unwrap());
    assert!(!store.spend("jkt:jti-1", later(fixture)).await.unwrap());
}

/// Spends distinct keys independently.
/// [contract:dpop-replay-store/spends-distinct-keys-independently]
pub async fn spends_distinct_keys_independently<F: DpopReplayStoreFixture>(fixture: &F) {
    let store = fixture.replay_store();
    for key in ["jkt:jti-1", "jkt:jti-2", "other:jti-1"] {
        assert!(store.spend(key, later(fixture)).await.unwrap(), "{key}");
    }
}

/// Lets exactly one of concurrent spends of one key succeed.
/// [contract:dpop-replay-store/lets-exactly-concurrent-spends-key]
pub async fn lets_exactly_one_concurrent_spend_of_key_succeed<F: DpopReplayStoreFixture>(
    fixture: &F,
) {
    let store = fixture.replay_store();
    let expires_at = later(fixture);
    let results = race(|_| store.spend("jkt:race", expires_at)).await;
    let spent = results
        .into_iter()
        .map(Result::unwrap)
        .filter(|spent| *spent);
    assert_eq!(spent.count(), 1);
}

/// Spends a key again once its record has expired.
/// [contract:dpop-replay-store/spends-key-again-once-record]
pub async fn spends_key_again_once_record_expired<F: DpopReplayStoreFixture>(fixture: &F) {
    let store = fixture.replay_store();
    let expired = fixture.now() - Duration::from_secs(1);
    assert!(store.spend("jkt:expired", expired).await.unwrap());
    assert!(store.spend("jkt:expired", later(fixture)).await.unwrap());
}
