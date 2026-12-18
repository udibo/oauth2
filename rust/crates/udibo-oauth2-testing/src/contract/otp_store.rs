//! The `otp-store` suite (`conformance/contracts/otp-store.yaml`): an
//! [`OtpStore`] counts every guess on its own, claims each code once, and
//! retires a pair's older codes when one is claimed, so a sign-in with the
//! newest code leaves no earlier code redeemable.

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use udibo_oauth2::clock::{Clock, SystemClock};
use udibo_oauth2::crypto::fill_random;
use udibo_oauth2::secret::SecretString;
use udibo_oauth2::services::async_trait;
use udibo_oauth2_identity::error::IdentityError;
use udibo_oauth2_identity::otp::{
    EmailOtpService, OtpDelivery, OtpRecord, OtpStore, VerifyOtpResult,
};

use super::{CONCURRENT_CALLERS, Fixture, race};

/// Builds the store under test for the `otp-store` suite.
pub trait OtpStoreFixture: Fixture {
    /// The store under test. The last case drives an [`EmailOtpService`]
    /// over it, which owns its store, so this hands out a shared handle.
    fn otp_store(&self) -> Arc<dyn OtpStore>;

    /// `true` for a store that keeps at most one active code per
    /// `(email, purpose)`, where `create` replaces the pair's code, such as
    /// an upsert on a unique `(email, purpose)` index. Such a store
    /// conforms: the suite then requires `create` to replace the code and
    /// drops the cases that need two codes active at once. The trade-off is
    /// availability: when overlapping requests each send a code and the
    /// later send fails, discarding the later code leaves no code the user
    /// can enter. Defaults to `false`.
    fn one_active_code(&self) -> bool {
        false
    }

    /// The time the store's clock reads, which the cases' times are relative
    /// to. Defaults to the system clock.
    fn now(&self) -> SystemTime {
        SystemClock.now()
    }
}

/// Expands to one test per `otp-store` case, in a module named
/// `otp_store_contract`, against a fresh store from `$fixture`, an
/// [`OtpStoreFixture`]. A second argument, such as `tokio::test`, makes each
/// case an `async fn` under that attribute.
#[macro_export]
macro_rules! run_otp_store_contract_tests {
    ($fixture:ty $(, $attribute:meta)?) => {
        $crate::__contract_suite!(
            otp_store_contract,
            otp_store,
            ($fixture $(, $attribute)?),
            [
                returns_none_when_pair_has_no_code,
                round_trips_every_field_of_created_record,
                returns_most_recently_created_active_record,
                replaces_pairs_active_code,
                one_code_store_returns_code_created_last,
                returns_greatest_created_at_not_last_inserted,
                returns_expired_record_rather_than_hiding_it,
                scopes_lookups_by_email_and_purpose,
                claims_active_code_for_exactly_one_concurrent_consumer,
                consume_takes_record_out_of_active_set,
                consume_retires_every_older_active_code,
                consume_leaves_code_newer_than_claimed_one,
                consume_retires_nothing_when_claim_fails,
                one_code_store_has_no_code_beside_claimed_one,
                consume_leaves_other_emails_and_purposes_active,
                consume_is_no_op_for_unknown_id,
                invalidate_by_id_deactivates_only_named_record,
                one_code_store_has_no_older_code_to_keep,
                invalidate_by_id_leaves_newer_code_active,
                invalidate_by_id_is_no_op_for_unknown_id,
                invalidate_deactivates_every_active_code_for_pair,
                invalidate_leaves_other_emails_and_purposes,
                invalidate_is_no_op_when_pair_has_no_code,
                record_attempt_returns_count_after_increment,
                record_attempt_returns_zero_for_unknown_id,
                record_attempt_counts_each_record_separately,
                record_attempt_gives_every_concurrent_guess_its_own_count,
                email_otp_service_leaves_no_older_code_redeemable,
            ]
        );
    };
}

const EMAIL: &str = "user@example.com";
const OTHER_EMAIL: &str = "other@example.com";
const THIRD_EMAIL: &str = "third@example.com";
const PURPOSE: &str = "signin";
const OTHER_PURPOSE: &str = "step-up";
const THIRD_PURPOSE: &str = "email-change";
const SECOND: Duration = Duration::from_secs(1);

/// A v4 UUID: record ids are the ids `EmailOtpService` issues, so a store
/// with a `uuid` id column accepts every one, known and unknown alike.
fn uuid() -> String {
    let mut bytes = [0u8; 16];
    fill_random(&mut bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

fn with(mut record: OtpRecord, change: impl FnOnce(&mut OtpRecord)) -> OtpRecord {
    change(&mut record);
    record
}

struct Case {
    store: Arc<dyn OtpStore>,
    now: SystemTime,
}

impl Case {
    fn new<F: OtpStoreFixture>(fixture: &F) -> Self {
        Self {
            store: fixture.otp_store(),
            now: fixture.now(),
        }
    }

    fn record(&self) -> OtpRecord {
        OtpRecord::new(
            uuid(),
            EMAIL,
            PURPOSE,
            "hash",
            self.now + Duration::from_secs(600),
            5,
            self.now,
        )
    }

    fn created_at(&self, created_at: SystemTime) -> OtpRecord {
        with(self.record(), |record| {
            record.created_at = created_at;
        })
    }

    async fn create(&self, record: &OtpRecord) {
        self.store.create(record.clone()).await.unwrap();
    }

    async fn active_id(&self, email: &str, purpose: &str) -> Option<String> {
        self.store
            .find_active(email, purpose)
            .await
            .unwrap()
            .map(|record| record.id)
    }

    async fn consume(&self, id: &str) -> bool {
        self.store.consume(id, None).await.unwrap()
    }
}

/// Answers `None` when the pair has no code.
/// [contract:otp-store/create-findactive/returns-null-pair-has-no]
pub async fn returns_none_when_pair_has_no_code<F: OtpStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    assert_eq!(case.active_id(EMAIL, PURPOSE).await, None);
}

/// Round-trips every field of a created record.
/// [contract:otp-store/create-findactive/round-trips-every-field-created]
pub async fn round_trips_every_field_of_created_record<F: OtpStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    let created = with(case.record(), |record| {
        record.code_hash = "hash-1".to_owned();
        record.max_attempts = 3;
    });
    case.create(&created).await;
    let found = case
        .store
        .find_active(EMAIL, PURPOSE)
        .await
        .unwrap()
        .expect("a created record must be findable");
    assert_eq!(found.id, created.id);
    assert_eq!(found.email, created.email);
    assert_eq!(found.purpose, created.purpose);
    assert_eq!(found.code_hash, created.code_hash);
    assert_eq!(found.expires_at, created.expires_at);
    assert_eq!(found.attempts, 0);
    assert_eq!(found.max_attempts, 3);
}

/// Answers the most recently created active record.
/// [contract:otp-store/create-findactive/returns-most-recently-created-active]
pub async fn returns_most_recently_created_active_record<F: OtpStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    let older = with(case.created_at(case.now - SECOND), |record| {
        record.code_hash = "old".to_owned();
    });
    let newer = with(case.created_at(case.now), |record| {
        record.code_hash = "new".to_owned();
    });
    case.create(&older).await;
    case.create(&newer).await;
    assert_eq!(
        case.active_id(EMAIL, PURPOSE).await,
        Some(newer.id),
        "a re-send supersedes the code before it"
    );
}

/// A store keeping one code per pair replaces the pair's code on `create`,
/// so the replaced code's id no longer consumes.
/// [contract:otp-store/create-findactive/replaces-pairs-active-code]
pub async fn replaces_pairs_active_code<F: OtpStoreFixture>(fixture: &F) {
    if !fixture.one_active_code() {
        return;
    }
    let case = Case::new(fixture);
    let older = case.created_at(case.now - SECOND);
    let newer = case.created_at(case.now);
    case.create(&older).await;
    case.create(&newer).await;
    assert!(
        !case.consume(&older.id).await,
        "one_active_code declares that a new code replaces the pair's code; \
         this store kept the older one active"
    );
    assert_eq!(case.active_id(EMAIL, PURPOSE).await, Some(newer.id));
}

/// Names what goes unchecked for a store keeping one code per pair: it
/// answers the code created last, whatever its `created_at`, since there is
/// no other code to order it against.
/// [contract:otp-store/create-findactive/store-keeping-code-per-pair]
pub async fn one_code_store_returns_code_created_last<F: OtpStoreFixture>(fixture: &F) {
    if fixture.one_active_code() {
        eprintln!(
            "not covered: a store keeping one code per pair has no other code to order by created_at"
        );
    }
}

/// Answers the greatest `created_at`, not the last inserted.
/// [contract:otp-store/create-findactive/returns-greatest-createdat-not-last]
pub async fn returns_greatest_created_at_not_last_inserted<F: OtpStoreFixture>(fixture: &F) {
    if fixture.one_active_code() {
        return;
    }
    let case = Case::new(fixture);
    let higher = case.created_at(case.now);
    let lower = case.created_at(case.now - SECOND);
    case.create(&higher).await;
    case.create(&lower).await;
    assert_eq!(
        case.active_id(EMAIL, PURPOSE).await,
        Some(higher.id),
        "verify consumes the record find_active returns and consume retires \
         records created no later than it; ordering by insertion under clock \
         drift leaves the other code redeemable"
    );
}

/// Answers an expired record rather than hiding it.
/// [contract:otp-store/create-findactive/returns-expired-record-rather-than]
pub async fn returns_expired_record_rather_than_hiding_it<F: OtpStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    let expired = with(case.record(), |record| {
        record.expires_at = case.now - SECOND;
    });
    case.create(&expired).await;
    assert!(
        case.active_id(EMAIL, PURPOSE).await.is_some(),
        "expiry is the service's call: it reports expired distinctly from \
         invalid, which it cannot do if the store swallows the row"
    );
}

/// Scopes lookups by email and by purpose.
/// [contract:otp-store/create-findactive/scopes-lookups-email-purpose]
pub async fn scopes_lookups_by_email_and_purpose<F: OtpStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.create(&case.record()).await;
    assert_eq!(case.active_id(OTHER_EMAIL, PURPOSE).await, None);
    assert_eq!(case.active_id(EMAIL, OTHER_PURPOSE).await, None);
}

/// Claims an active code for exactly one of [`CONCURRENT_CALLERS`]
/// concurrent consumers.
/// [contract:otp-store/consume/claims-active-code-exactly-n]
pub async fn claims_active_code_for_exactly_one_concurrent_consumer<F: OtpStoreFixture>(
    fixture: &F,
) {
    let case = Case::new(fixture);
    let created = case.record();
    case.create(&created).await;
    let results = race(|_| case.store.consume(&created.id, None)).await;
    let claimed = results
        .into_iter()
        .filter(|result| *result.as_ref().unwrap())
        .count();
    assert_eq!(
        claimed, 1,
        "a code is single-use: {CONCURRENT_CALLERS} consumers racing one code \
         must not each be told they claimed it"
    );
    assert!(!case.consume(&uuid()).await);
}

/// Takes the claimed record out of the active set.
/// [contract:otp-store/consume/takes-record-out-active-set]
pub async fn consume_takes_record_out_of_active_set<F: OtpStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    let created = case.record();
    case.create(&created).await;
    case.consume(&created.id).await;
    assert_eq!(case.active_id(EMAIL, PURPOSE).await, None);
}

/// Retires every older active code for the pair.
/// [contract:otp-store/consume/retires-every-older-active-code]
pub async fn consume_retires_every_older_active_code<F: OtpStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    let oldest = case.created_at(case.now - 2 * SECOND);
    let older = case.created_at(case.now - SECOND);
    let newest = case.created_at(case.now);
    case.create(&oldest).await;
    case.create(&older).await;
    case.create(&newest).await;
    assert!(case.consume(&newest.id).await);
    assert_eq!(
        case.active_id(EMAIL, PURPOSE).await,
        None,
        "a sign-in with the newest code must end the older codes' window; \
         otherwise each stays redeemable until it expires"
    );
    assert!(!case.consume(&older.id).await);
    assert!(!case.consume(&oldest.id).await);
}

/// Leaves a code newer than the claimed one active.
/// [contract:otp-store/consume/leaves-code-newer-than-claimed]
pub async fn consume_leaves_code_newer_than_claimed_one<F: OtpStoreFixture>(fixture: &F) {
    if fixture.one_active_code() {
        return;
    }
    let case = Case::new(fixture);
    let claimed = case.created_at(case.now - SECOND);
    let newer = case.created_at(case.now);
    case.create(&claimed).await;
    case.create(&newer).await;
    assert!(case.consume(&claimed.id).await);
    assert_eq!(
        case.active_id(EMAIL, PURPOSE).await,
        Some(newer.id),
        "a code a concurrent request minted after the claimed one is not \
         older than it and must survive"
    );
}

/// Retires nothing when the claim fails.
/// [contract:otp-store/consume/retires-nothing-claim-fails]
pub async fn consume_retires_nothing_when_claim_fails<F: OtpStoreFixture>(fixture: &F) {
    if fixture.one_active_code() {
        return;
    }
    let case = Case::new(fixture);
    let older = case.created_at(case.now - SECOND);
    let discarded = case.created_at(case.now);
    case.create(&older).await;
    case.create(&discarded).await;
    case.store.invalidate_by_id(&discarded.id).await.unwrap();
    assert!(!case.consume(&discarded.id).await);
    assert_eq!(
        case.active_id(EMAIL, PURPOSE).await,
        Some(older.id),
        "only a successful claim retires older codes; a stale or repeated \
         consume must leave the delivered code usable"
    );
}

/// Names what goes unchecked for a store keeping one code per pair: there is
/// no newer or older code beside the claimed one, so a re-send replaces the
/// code a sign-in is verifying and that sign-in reports invalid.
/// [contract:otp-store/consume/store-keeping-code-per-pair]
pub async fn one_code_store_has_no_code_beside_claimed_one<F: OtpStoreFixture>(fixture: &F) {
    if fixture.one_active_code() {
        eprintln!(
            "not covered: a store keeping one code per pair has no newer or older code beside the claimed one"
        );
    }
}

/// Leaves other emails and other purposes active, older or newer.
/// [contract:otp-store/consume/leaves-other-emails-other-purposes]
pub async fn consume_leaves_other_emails_and_purposes_active<F: OtpStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    let claimed = case.created_at(case.now);
    let others = [
        with(case.created_at(case.now - SECOND), |record| {
            record.email = OTHER_EMAIL.to_owned();
        }),
        with(case.created_at(case.now + SECOND), |record| {
            record.email = THIRD_EMAIL.to_owned();
        }),
        with(case.created_at(case.now - SECOND), |record| {
            record.purpose = OTHER_PURPOSE.to_owned();
        }),
        with(case.created_at(case.now + SECOND), |record| {
            record.purpose = THIRD_PURPOSE.to_owned();
        }),
    ];
    for other in &others {
        case.create(other).await;
    }
    case.create(&claimed).await;
    assert!(case.consume(&claimed.id).await);
    for other in others {
        assert_eq!(
            case.active_id(&other.email, &other.purpose).await,
            Some(other.id),
            "a claim retires only the claimed pair's older codes; a code for \
             another email or purpose, older or newer, stays active"
        );
    }
}

/// Consuming an unknown id changes nothing.
/// [contract:otp-store/consume/no-op-unknown-id]
pub async fn consume_is_no_op_for_unknown_id<F: OtpStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    let created = case.record();
    case.create(&created).await;
    case.consume(&uuid()).await;
    assert_eq!(case.active_id(EMAIL, PURPOSE).await, Some(created.id));
}

/// Deactivates only the named record.
/// [contract:otp-store/invalidatebyid/deactivates-only-named-record]
pub async fn invalidate_by_id_deactivates_only_named_record<F: OtpStoreFixture>(fixture: &F) {
    if fixture.one_active_code() {
        return;
    }
    let case = Case::new(fixture);
    let undelivered = case.created_at(case.now);
    let previous = case.created_at(case.now - SECOND);
    case.create(&previous).await;
    case.create(&undelivered).await;
    case.store.invalidate_by_id(&undelivered.id).await.unwrap();
    assert_eq!(
        case.active_id(EMAIL, PURPOSE).await,
        Some(previous.id),
        "discarding an undeliverable code must not take a concurrent \
         request's code with it"
    );
}

/// Names what goes unchecked for a store keeping one code per pair: when
/// overlapping requests each send a code and the later send fails,
/// discarding it leaves no code the user can enter.
/// [contract:otp-store/invalidatebyid/store-keeping-code-per-pair]
pub async fn one_code_store_has_no_older_code_to_keep<F: OtpStoreFixture>(fixture: &F) {
    if fixture.one_active_code() {
        eprintln!(
            "not covered: a store keeping one code per pair has no older code to keep when a later send fails"
        );
    }
}

/// Invalidating an older code by id leaves a newer code active.
/// [contract:otp-store/invalidatebyid/leaves-newer-code-active]
pub async fn invalidate_by_id_leaves_newer_code_active<F: OtpStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    let older = case.created_at(case.now - SECOND);
    let newer = case.created_at(case.now);
    case.create(&older).await;
    case.create(&newer).await;
    case.store.invalidate_by_id(&older.id).await.unwrap();
    assert_eq!(
        case.active_id(EMAIL, PURPOSE).await,
        Some(newer.id),
        "a slow failed send discards its own code, never the code a retry \
         has since delivered"
    );
}

/// Invalidating an unknown id changes nothing.
/// [contract:otp-store/invalidatebyid/no-op-unknown-id]
pub async fn invalidate_by_id_is_no_op_for_unknown_id<F: OtpStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    let created = case.record();
    case.create(&created).await;
    case.store.invalidate_by_id(&uuid()).await.unwrap();
    assert_eq!(case.active_id(EMAIL, PURPOSE).await, Some(created.id));
}

/// Deactivates every active code for the pair.
/// [contract:otp-store/invalidate/deactivates-every-active-code-pair]
pub async fn invalidate_deactivates_every_active_code_for_pair<F: OtpStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.create(&case.created_at(case.now - SECOND)).await;
    case.create(&case.record()).await;
    case.store.invalidate(EMAIL, PURPOSE).await.unwrap();
    assert_eq!(case.active_id(EMAIL, PURPOSE).await, None);
}

/// Leaves other emails and other purposes alone.
/// [contract:otp-store/invalidate/leaves-other-emails-other-purposes]
pub async fn invalidate_leaves_other_emails_and_purposes<F: OtpStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.create(&case.record()).await;
    case.create(&with(case.record(), |record| {
        record.email = OTHER_EMAIL.to_owned();
    }))
    .await;
    case.create(&with(case.record(), |record| {
        record.purpose = OTHER_PURPOSE.to_owned();
    }))
    .await;
    case.store.invalidate(EMAIL, PURPOSE).await.unwrap();
    assert!(case.active_id(OTHER_EMAIL, PURPOSE).await.is_some());
    assert!(case.active_id(EMAIL, OTHER_PURPOSE).await.is_some());
}

/// Invalidating a pair with no active code changes nothing.
/// [contract:otp-store/invalidate/no-op-pair-has-no]
pub async fn invalidate_is_no_op_when_pair_has_no_code<F: OtpStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    case.store.invalidate(EMAIL, PURPOSE).await.unwrap();
    assert_eq!(case.active_id(EMAIL, PURPOSE).await, None);
}

/// Answers the count after the increment.
/// [contract:otp-store/recordattempt/returns-count-after-increment]
pub async fn record_attempt_returns_count_after_increment<F: OtpStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    let created = case.record();
    case.create(&created).await;
    for expected in 1..=3 {
        assert_eq!(
            case.store.record_attempt(&created.id).await.unwrap(),
            expected
        );
    }
}

/// Answers 0 for an unknown id.
/// [contract:otp-store/recordattempt/returns-0-unknown-id]
pub async fn record_attempt_returns_zero_for_unknown_id<F: OtpStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    assert_eq!(case.store.record_attempt(&uuid()).await.unwrap(), 0);
}

/// Counts each record separately.
/// [contract:otp-store/recordattempt/counts-each-record-separately]
pub async fn record_attempt_counts_each_record_separately<F: OtpStoreFixture>(fixture: &F) {
    let case = Case::new(fixture);
    let mine = case.record();
    let theirs = with(case.record(), |record| {
        record.email = OTHER_EMAIL.to_owned();
    });
    case.create(&mine).await;
    case.create(&theirs).await;
    case.store.record_attempt(&mine.id).await.unwrap();
    case.store.record_attempt(&mine.id).await.unwrap();
    assert_eq!(case.store.record_attempt(&theirs.id).await.unwrap(), 1);
}

/// Gives every concurrent guess its own count.
/// [contract:otp-store/recordattempt/gives-every-concurrent-guess-own]
pub async fn record_attempt_gives_every_concurrent_guess_its_own_count<F: OtpStoreFixture>(
    fixture: &F,
) {
    let case = Case::new(fixture);
    let created = case.record();
    case.create(&created).await;
    let mut counts: Vec<u32> =
        futures_util::future::join_all((0..5).map(|_| case.store.record_attempt(&created.id)))
            .await
            .into_iter()
            .map(Result::unwrap)
            .collect();
    counts.sort_unstable();
    assert_eq!(
        counts,
        [1, 2, 3, 4, 5],
        "the guess budget is spent by the returned count: concurrent guesses \
         sharing one count spend the budget once and let the rest through"
    );
}

/// The store under test with `invalidate` turned into a no-op, so two
/// overlapping requests leave two codes active.
struct Overlapping(Arc<dyn OtpStore>);

#[async_trait]
impl OtpStore for Overlapping {
    async fn create(&self, record: OtpRecord) -> Result<(), IdentityError> {
        self.0.create(record).await
    }

    async fn find_active(
        &self,
        email: &str,
        purpose: &str,
    ) -> Result<Option<OtpRecord>, IdentityError> {
        self.0.find_active(email, purpose).await
    }

    async fn record_attempt(&self, id: &str) -> Result<u32, IdentityError> {
        self.0.record_attempt(id).await
    }

    async fn consume(
        &self,
        id: &str,
        subject: Option<&str>,
    ) -> Result<bool, IdentityError> {
        self.0.consume(id, subject).await
    }

    async fn invalidate_by_id(&self, id: &str) -> Result<(), IdentityError> {
        self.0.invalidate_by_id(id).await
    }

    async fn invalidate(&self, _email: &str, _purpose: &str) -> Result<(), IdentityError> {
        Ok(())
    }
}

#[derive(Default)]
struct Captured(Mutex<Vec<(String, String)>>);

#[async_trait]
impl OtpDelivery for Captured {
    async fn deliver(
        &self,
        code: &SecretString,
        _expires_at: SystemTime,
        code_id: &str,
    ) -> Result<(), IdentityError> {
        self.0
            .lock()
            .unwrap()
            .push((code_id.to_owned(), code.expose_secret().to_owned()));
        Ok(())
    }
}

/// An [`EmailOtpService`] over the store leaves no older code redeemable
/// after a successful verify.
/// [contract:otp-store/emailotpservice-over-store/leaves-no-older-code-redeemable]
pub async fn email_otp_service_leaves_no_older_code_redeemable<F: OtpStoreFixture>(fixture: &F) {
    let store = fixture.otp_store();
    let overlapping = EmailOtpService::new(Arc::new(Overlapping(Arc::clone(&store))));
    let delivered = Captured::default();
    for _ in 0..2 {
        overlapping
            .request(EMAIL, PURPOSE, &delivered)
            .await
            .unwrap();
    }
    let newest = store
        .find_active(EMAIL, PURPOSE)
        .await
        .unwrap()
        .expect("a requested code must be findable");
    let codes = delivered.0.lock().unwrap().clone();
    let newest_code = codes
        .iter()
        .find(|(id, _)| *id == newest.id)
        .map(|(_, code)| code.clone())
        .expect("the newest code was delivered");
    let older_code = codes
        .iter()
        .find(|(id, _)| *id != newest.id)
        .map(|(_, code)| code.clone())
        .expect("the older code was delivered");
    let service = EmailOtpService::new(store);
    assert_eq!(
        service.verify(EMAIL, PURPOSE, &newest_code).await.unwrap(),
        VerifyOtpResult::Success
    );
    assert_eq!(
        service.verify(EMAIL, PURPOSE, &older_code).await.unwrap(),
        VerifyOtpResult::Invalid,
        "two overlapping requests left two codes; signing in with the newest \
         must not leave the older one redeemable"
    );
}
