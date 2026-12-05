//! The `token-flow-store` suite (`conformance/contracts/token-flow-store.yaml`):
//! a [`TokenFlowStore`] keeps every record it saves, claims each one once
//! even under concurrent redemption, and invalidates only pending records.

use std::time::{Duration, SystemTime};

use serde_json::json;
use udibo_oauth2::clock::{Clock, SystemClock};
use udibo_oauth2::crypto::random_token;
use udibo_oauth2_identity::token_flow::{TokenFlowRecord, TokenFlowStore};

use super::{CONCURRENT_CALLERS, Fixture, race};

/// Builds the store under test for the `token-flow-store` suite.
pub trait TokenFlowStoreFixture: Fixture {
    /// The store under test.
    fn token_flow_store(&self) -> &dyn TokenFlowStore;

    /// The subject the cases issue tokens for, in the application's id
    /// format; a store whose rows reference a users table needs it to exist.
    fn subject(&self) -> String {
        "user-1".to_owned()
    }

    /// A second subject, distinct from [`subject`](Self::subject).
    fn other_subject(&self) -> String {
        "user-2".to_owned()
    }

    /// The time the store's clock reads, which the cases' times are relative
    /// to. Defaults to the system clock.
    fn now(&self) -> SystemTime {
        SystemClock.now()
    }
}

/// Expands to one test per `token-flow-store` case, in a module named
/// `token_flow_store_contract`, against a fresh store from `$fixture`, a
/// [`TokenFlowStoreFixture`]. A second argument, such as `tokio::test`,
/// makes each case an `async fn` under that attribute.
#[macro_export]
macro_rules! run_token_flow_store_contract_tests {
    ($fixture:ty $(, $attribute:meta)?) => {
        $crate::__contract_suite!(
            token_flow_store_contract,
            token_flow_store,
            ($fixture $(, $attribute)?),
            [
                returns_none_for_unknown_token_hash,
                round_trips_every_field_of_saved_record,
                returns_expired_record_rather_than_hiding_it,
                keeps_records_with_different_hashes_independent,
                claims_live_record_and_stamps_it,
                refuses_record_already_consumed_keeping_first_stamp,
                refuses_unknown_token_hash,
                claims_token_for_exactly_one_concurrent_redemption,
                claims_both_tokens_when_two_are_redeemed_concurrently,
                replaces_pairs_pending_records_with_new_one,
                replace_round_trips_every_field_of_new_record,
                replace_keeps_consumed_records_other_subjects_and_purposes,
                leaves_exactly_one_of_concurrent_replacements_pending,
                drops_pending_tokens_for_pair,
                delete_leaves_other_subjects_and_purposes,
                delete_is_no_op_when_pair_has_no_tokens,
                delete_keeps_already_consumed_record,
            ]
        );
    };
}

const PURPOSE: &str = "password-reset";
const OTHER_PURPOSE: &str = "email-verification";

struct Case<'a, F: TokenFlowStoreFixture> {
    fixture: &'a F,
    id: String,
}

impl<'a, F: TokenFlowStoreFixture> Case<'a, F> {
    fn new(fixture: &'a F) -> Self {
        Self {
            fixture,
            id: random_token(12),
        }
    }

    fn store(&self) -> &'a dyn TokenFlowStore {
        self.fixture.token_flow_store()
    }

    fn hash(&self, name: &str) -> String {
        format!("hash-{name}-{}", self.id)
    }

    fn record(&self, name: &str) -> TokenFlowRecord {
        let now = self.fixture.now();
        TokenFlowRecord::new(
            self.hash(name),
            PURPOSE,
            self.fixture.subject(),
            now + Duration::from_secs(60),
            now,
        )
    }

    async fn get(&self, name: &str) -> Option<TokenFlowRecord> {
        self.store().get(&self.hash(name)).await.unwrap()
    }

    async fn save(&self, record: TokenFlowRecord) {
        self.store().save(record).await.unwrap();
    }
}

/// Answers `None` for an unknown token hash.
/// [contract:token-flow-store/save-get/returns-null-unknown-token-hash]
pub async fn returns_none_for_unknown_token_hash<F: TokenFlowStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    assert_eq!(case.get("unknown").await, None);
}

/// Round-trips every field of a saved record.
/// [contract:token-flow-store/save-get/round-trips-every-field-saved]
pub async fn round_trips_every_field_of_saved_record<F: TokenFlowStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    let mut saved = case.record("1");
    saved.data = json!({
        "email": "user@example.com",
        "binding": "a-sign-in-link-binding",
        "nested": {"list": [1, "two"]},
    })
    .as_object()
    .cloned();
    case.save(saved.clone()).await;
    let fetched = case
        .get("1")
        .await
        .expect("a saved record must be readable back");
    assert_eq!(fetched.purpose, saved.purpose);
    assert_eq!(fetched.subject, saved.subject);
    assert_eq!(fetched.data, saved.data);
    assert_eq!(fetched.expires_at, saved.expires_at);
    assert_eq!(fetched.created_at, saved.created_at);
    assert_eq!(fetched.consumed_at, None);
}

/// Returns an expired record rather than hiding it.
/// [contract:token-flow-store/save-get/returns-expired-record-rather-than]
pub async fn returns_expired_record_rather_than_hiding_it<F: TokenFlowStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    let mut expired = case.record("expired");
    expired.expires_at = fixture.now() - Duration::from_secs(1);
    case.save(expired).await;
    assert!(
        case.get("expired").await.is_some(),
        "expiry is the service's call: it reports `expired` distinctly from `invalid`"
    );
}

/// Keeps records with different hashes independent.
/// [contract:token-flow-store/save-get/keeps-records-different-hashes-independent]
pub async fn keeps_records_with_different_hashes_independent<F: TokenFlowStoreFixture>(
    fixture: &F,
) {
    let case = Case::new(fixture);
    case.save(case.record("1")).await;
    case.save(case.record("2")).await;
    assert_eq!(
        case.get("1").await.map(|r| r.token_hash),
        Some(case.hash("1"))
    );
    assert_eq!(
        case.get("2").await.map(|r| r.token_hash),
        Some(case.hash("2"))
    );
}

/// Claims a live record and stamps it.
/// [contract:token-flow-store/markconsumed/claims-live-record-stamps]
pub async fn claims_live_record_and_stamps_it<F: TokenFlowStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.save(case.record("1")).await;
    let consumed_at = fixture.now();
    assert!(
        case.store()
            .mark_consumed(&case.hash("1"), consumed_at)
            .await
            .unwrap()
    );
    assert_eq!(
        case.get("1").await.and_then(|r| r.consumed_at),
        Some(consumed_at)
    );
}

/// Refuses a record already consumed, keeping the first stamp.
/// [contract:token-flow-store/markconsumed/refuses-record-already-consumed-keeping]
pub async fn refuses_record_already_consumed_keeping_first_stamp<F: TokenFlowStoreFixture>(
    fixture: &F,
) {
    let case = Case::new(fixture);
    case.save(case.record("1")).await;
    let first = fixture.now();
    case.store()
        .mark_consumed(&case.hash("1"), first)
        .await
        .unwrap();
    let later = first + Duration::from_secs(5);
    assert!(
        !case
            .store()
            .mark_consumed(&case.hash("1"), later)
            .await
            .unwrap()
    );
    assert_eq!(
        case.get("1").await.and_then(|r| r.consumed_at),
        Some(first),
        "a losing claim must not overwrite the winner's record"
    );
}

/// Refuses an unknown token hash.
/// [contract:token-flow-store/markconsumed/refuses-unknown-token-hash]
pub async fn refuses_unknown_token_hash<F: TokenFlowStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    assert!(
        !case
            .store()
            .mark_consumed(&case.hash("unknown"), fixture.now())
            .await
            .unwrap()
    );
}

/// Claims a token for exactly one of several concurrent redemptions.
/// [contract:token-flow-store/markconsumed/claims-token-exactly-n-concurrent]
pub async fn claims_token_for_exactly_one_concurrent_redemption<F: TokenFlowStoreFixture>(
    fixture: &F,
) {
    let case = Case::new(fixture);
    case.save(case.record("1")).await;
    let now = fixture.now();
    let hash = case.hash("1");
    let results = race(|caller| {
        let at = now + Duration::from_millis(caller as u64);
        case.store().mark_consumed(&hash, at)
    })
    .await;
    let claimed = results
        .into_iter()
        .map(Result::unwrap)
        .filter(|c| *c)
        .count();
    assert_eq!(
        claimed, 1,
        "a link is single-use: {CONCURRENT_CALLERS} requests racing one link must not each claim it"
    );
}

/// Claims both tokens when two different ones are redeemed concurrently.
/// [contract:token-flow-store/markconsumed/claims-both-tokens-two-different]
pub async fn claims_both_tokens_when_two_are_redeemed_concurrently<F: TokenFlowStoreFixture>(
    fixture: &F,
) {
    let case = Case::new(fixture);
    case.save(case.record("1")).await;
    case.save(case.record("2")).await;
    let now = fixture.now();
    let (first, second) = (case.hash("1"), case.hash("2"));
    let results = futures_util::future::join_all([
        case.store().mark_consumed(&first, now),
        case.store().mark_consumed(&second, now),
    ])
    .await;
    assert_eq!(
        results
            .into_iter()
            .map(Result::unwrap)
            .filter(|c| *c)
            .count(),
        2
    );
    assert!(
        case.get("1").await.and_then(|r| r.consumed_at).is_some()
            && case.get("2").await.and_then(|r| r.consumed_at).is_some(),
        "neither stamp may be lost to the other's stale read"
    );
}

/// Replaces the pair's pending records with the new one.
/// [contract:token-flow-store/replacepending/replaces-pairs-pending-records-new]
pub async fn replaces_pairs_pending_records_with_new_one<F: TokenFlowStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.save(case.record("old")).await;
    case.store()
        .replace_pending(case.record("new"))
        .await
        .unwrap();
    assert_eq!(case.get("old").await, None);
    assert_eq!(
        case.get("new").await.map(|r| r.token_hash),
        Some(case.hash("new"))
    );
}

/// Round-trips every field of the record `replace_pending` stores, which is
/// how the service stores every delivered link.
/// [contract:token-flow-store/replacepending/round-trips-every-field-new]
pub async fn replace_round_trips_every_field_of_new_record<F: TokenFlowStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.save(case.record("old")).await;
    let mut replacement = case.record("new");
    replacement.expires_at = case.fixture.now() + Duration::from_secs(120);
    replacement.created_at = case.fixture.now() - Duration::from_secs(1);
    replacement.data = json!({
        "email": "user@example.com",
        "binding": "a-sign-in-link-binding",
        "nested": {"list": [1, "two"]},
    })
    .as_object()
    .cloned();
    case.store()
        .replace_pending(replacement.clone())
        .await
        .unwrap();
    let fetched = case
        .get("new")
        .await
        .expect("the replacement must be readable back");
    assert_eq!(fetched.purpose, replacement.purpose);
    assert_eq!(fetched.subject, replacement.subject);
    assert_eq!(
        fetched.data, replacement.data,
        "a dropped binding turns a browser-bound link into an unbound one"
    );
    assert_eq!(fetched.expires_at, replacement.expires_at);
    assert_eq!(fetched.created_at, replacement.created_at);
    assert_eq!(fetched.consumed_at, None);
}

/// Keeps consumed records, other subjects and other purposes.
/// [contract:token-flow-store/replacepending/keeps-consumed-records-other-subjects]
pub async fn replace_keeps_consumed_records_other_subjects_and_purposes<
    F: TokenFlowStoreFixture,
>(
    fixture: &F,
) {
    let case = Case::new(fixture);
    case.save(case.record("used")).await;
    assert!(
        case.store()
            .mark_consumed(&case.hash("used"), fixture.now())
            .await
            .unwrap()
    );
    let mut other_subject = case.record("other-subject");
    other_subject.subject = fixture.other_subject();
    case.save(other_subject).await;
    let mut other_purpose = case.record("other-purpose");
    other_purpose.purpose = OTHER_PURPOSE.to_owned();
    case.save(other_purpose).await;

    case.store()
        .replace_pending(case.record("new"))
        .await
        .unwrap();

    assert!(
        case.get("used").await.and_then(|r| r.consumed_at).is_some(),
        "a consumed record must survive so inspect can answer `consumed`"
    );
    assert!(case.get("other-subject").await.is_some());
    assert!(case.get("other-purpose").await.is_some());
}

/// Leaves exactly one of several concurrent replacements pending.
/// [contract:token-flow-store/replacepending/leaves-exactly-n-concurrent-replacements]
pub async fn leaves_exactly_one_of_concurrent_replacements_pending<F: TokenFlowStoreFixture>(
    fixture: &F,
) {
    let case = Case::new(fixture);
    let results = race(|caller| {
        case.store()
            .replace_pending(case.record(&format!("racer-{caller}")))
    })
    .await;
    for result in results {
        result.unwrap();
    }
    let mut pending = 0;
    for caller in 0..CONCURRENT_CALLERS {
        if case
            .get(&format!("racer-{caller}"))
            .await
            .is_some_and(|r| r.consumed_at.is_none())
        {
            pending += 1;
        }
    }
    assert_eq!(
        pending, 1,
        "each replacement invalidates the others: interleaved deletes and inserts leave several live links"
    );
}

/// Drops the pending tokens for one `(purpose, subject)`.
/// [contract:token-flow-store/deletebysubject/drops-pending-tokens]
pub async fn drops_pending_tokens_for_pair<F: TokenFlowStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.save(case.record("1")).await;
    case.save(case.record("2")).await;
    case.store()
        .delete_by_subject(PURPOSE, &fixture.subject())
        .await
        .unwrap();
    assert_eq!(case.get("1").await, None);
    assert_eq!(case.get("2").await, None);
}

/// Leaves other subjects and other purposes alone.
/// [contract:token-flow-store/deletebysubject/leaves-other-subjects-other-purposes]
pub async fn delete_leaves_other_subjects_and_purposes<F: TokenFlowStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.save(case.record("mine")).await;
    let mut other_subject = case.record("other-subject");
    other_subject.subject = fixture.other_subject();
    case.save(other_subject).await;
    let mut other_purpose = case.record("other-purpose");
    other_purpose.purpose = OTHER_PURPOSE.to_owned();
    case.save(other_purpose).await;
    case.store()
        .delete_by_subject(PURPOSE, &fixture.subject())
        .await
        .unwrap();
    assert_eq!(case.get("mine").await, None);
    assert!(
        case.get("other-subject").await.is_some(),
        "another subject's token must survive"
    );
    assert!(
        case.get("other-purpose").await.is_some(),
        "the same subject's token for another purpose must survive"
    );
}

/// Is a no-op when the pair has no tokens.
/// [contract:token-flow-store/deletebysubject/no-op-pair-has-no]
pub async fn delete_is_no_op_when_pair_has_no_tokens<F: TokenFlowStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.save(case.record("1")).await;
    case.store()
        .delete_by_subject(PURPOSE, &fixture.other_subject())
        .await
        .unwrap();
    assert!(case.get("1").await.is_some());
}

/// Keeps an already-consumed record so it still reads as consumed.
/// [contract:token-flow-store/deletebysubject/keeps-already-consumed-record-so]
pub async fn delete_keeps_already_consumed_record<F: TokenFlowStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.save(case.record("used")).await;
    case.save(case.record("pending")).await;
    assert!(
        case.store()
            .mark_consumed(&case.hash("used"), fixture.now())
            .await
            .unwrap()
    );
    case.store()
        .delete_by_subject(PURPOSE, &fixture.subject())
        .await
        .unwrap();
    assert_eq!(
        case.get("pending").await,
        None,
        "the pending token must be dropped"
    );
    let used = case
        .get("used")
        .await
        .expect("a consumed record must survive");
    assert!(
        used.consumed_at.is_some(),
        "the surviving record must keep its stamp"
    );
}
