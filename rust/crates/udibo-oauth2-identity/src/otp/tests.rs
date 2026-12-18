use std::sync::Mutex as StdMutex;

use futures_executor::block_on;
use futures_util::future::join_all;

use super::*;
use crate::error::IdentityErrorCode;
use crate::rate_limit::{DefaultRateLimiter, MemoryRateLimitStore, RateLimitResult};
use crate::test_support::ManualClock;

#[derive(Default)]
struct Outbox(StdMutex<Vec<(String, SystemTime, String)>>);

impl Outbox {
    fn code(&self, index: usize) -> String {
        self.0.lock().unwrap()[index].0.clone()
    }

    fn len(&self) -> usize {
        self.0.lock().unwrap().len()
    }
}

#[async_trait]
impl OtpDelivery for Outbox {
    async fn deliver(
        &self,
        code: &SecretString,
        expires_at: SystemTime,
        id: &str,
    ) -> Result<(), IdentityError> {
        self.0
            .lock()
            .unwrap()
            .push((code.expose_secret().to_owned(), expires_at, id.to_owned()));
        Ok(())
    }
}

struct Setup {
    service: EmailOtpService,
    store: Arc<MemoryOtpStore>,
    outbox: Outbox,
    clock: Arc<ManualClock>,
}

impl Setup {
    fn new(configure: impl FnOnce(EmailOtpService) -> EmailOtpService) -> Self {
        let store = Arc::new(MemoryOtpStore::new());
        let clock = ManualClock::new();
        let service = configure(EmailOtpService::new(store.clone()).with_clock(clock.clone()));
        Self {
            service,
            store,
            outbox: Outbox::default(),
            clock,
        }
    }

    fn request(&self, email: &str, purpose: &str) -> Result<RequestedOtp, IdentityError> {
        block_on(self.service.request(email, purpose, &self.outbox))
    }

    fn verify(&self, email: &str, purpose: &str, code: &str) -> VerifyOtpResult {
        block_on(self.service.verify(email, purpose, code)).unwrap()
    }
}

struct RecordingStore {
    inner: Arc<MemoryOtpStore>,
    attempted: StdMutex<Vec<String>>,
}

#[async_trait]
impl OtpStore for RecordingStore {
    async fn create(&self, record: OtpRecord) -> Result<(), IdentityError> {
        self.inner.create(record).await
    }

    async fn find_active(
        &self,
        email: &str,
        purpose: &str,
    ) -> Result<Option<OtpRecord>, IdentityError> {
        self.inner.find_active(email, purpose).await
    }

    async fn record_attempt(&self, id: &str) -> Result<u32, IdentityError> {
        self.attempted.lock().unwrap().push(id.to_owned());
        self.inner.record_attempt(id).await
    }

    async fn consume(&self, id: &str) -> Result<bool, IdentityError> {
        self.inner.consume(id).await
    }

    async fn invalidate_by_id(&self, id: &str) -> Result<(), IdentityError> {
        self.inner.invalidate_by_id(id).await
    }

    async fn invalidate(&self, email: &str, purpose: &str) -> Result<(), IdentityError> {
        self.inner.invalidate(email, purpose).await
    }
}

fn digits(n: usize) -> NonZeroUsize {
    NonZeroUsize::new(n).unwrap()
}

#[test]
fn delivers_a_numeric_code_of_the_configured_length() {
    let setup = Setup::new(|s| s.with_digits(digits(8)));
    setup.request("a@b.co", "signin").unwrap();
    assert_eq!(setup.outbox.len(), 1);
    let code = setup.outbox.code(0);
    assert_eq!(code.len(), 8);
    assert!(code.bytes().all(|b| b.is_ascii_digit()));
}

#[test]
fn defaults_to_6_digits_and_a_10_minute_lifetime() {
    let setup = Setup::new(|s| s);
    let requested = setup.request("a@b.co", "signin").unwrap();
    assert_eq!(setup.outbox.code(0).len(), 6);
    assert_eq!(
        requested.expires_at,
        setup.clock.now() + Duration::from_secs(600)
    );
    assert_eq!(setup.outbox.0.lock().unwrap()[0].1, requested.expires_at);
}

#[test]
fn stores_only_a_hash_of_the_code() {
    let setup = Setup::new(|s| s);
    setup.request("a@b.co", "signin").unwrap();
    let record = block_on(setup.store.find_active("a@b.co", "signin"))
        .unwrap()
        .unwrap();
    assert_eq!(record.attempts, 0);
    assert!(!record.code_hash.contains(&setup.outbox.code(0)));
    assert_eq!(
        record.code_hash,
        sha256_hash(&format!("signin\na@b.co\n{}", setup.outbox.code(0)))
    );
}

#[test]
fn verifies_the_right_code_once() {
    let setup = Setup::new(|s| s);
    setup.request("a@b.co", "signin").unwrap();
    let code = setup.outbox.code(0);
    assert_eq!(
        setup.verify("a@b.co", "signin", &code),
        VerifyOtpResult::Success
    );
    assert_eq!(
        setup.verify("a@b.co", "signin", &code),
        VerifyOtpResult::Invalid
    );
}

#[test]
fn binds_an_account_code_to_its_issuance_time_subject() {
    let setup = Setup::new(|s| s);
    block_on(setup.service.request_for_subject(
        "a@b.co",
        "signin",
        Some("account-a"),
        &setup.outbox,
    ))
    .unwrap();
    let code = setup.outbox.code(0);
    assert_eq!(
        block_on(
            setup
                .service
                .verify_for_subject("a@b.co", "signin", Some("account-b"), &code,)
        )
        .unwrap(),
        VerifyOtpResult::Invalid
    );
    assert_eq!(
        block_on(
            setup
                .service
                .verify_for_subject("a@b.co", "signin", Some("account-a"), &code,)
        )
        .unwrap(),
        VerifyOtpResult::Success
    );
}

#[test]
fn tolerates_whitespace_in_the_submitted_code() {
    let setup = Setup::new(|s| s);
    setup.request("a@b.co", "signin").unwrap();
    let code = setup.outbox.code(0);
    let spaced = format!(" {} \u{A0}{}\u{FEFF} ", &code[..3], &code[3..]);
    assert_eq!(
        setup.verify("a@b.co", "signin", &spaced),
        VerifyOtpResult::Success
    );
}

#[test]
fn rejects_a_wrong_code_another_emails_code_and_an_unknown_email() {
    let setup = Setup::new(|s| s);
    setup.request("a@b.co", "signin").unwrap();
    let code = setup.outbox.code(0);
    let wrong = if code == "000000" { "111111" } else { "000000" };
    assert_eq!(
        setup.verify("a@b.co", "signin", wrong),
        VerifyOtpResult::Invalid
    );
    assert_eq!(
        setup.verify("x@b.co", "signin", &code),
        VerifyOtpResult::Invalid
    );
    assert_eq!(
        setup.verify("ghost@b.co", "signin", "123456"),
        VerifyOtpResult::Invalid
    );
}

#[test]
fn missing_and_live_records_each_reserve_one_store_attempt() {
    let inner = Arc::new(MemoryOtpStore::new());
    let store = Arc::new(RecordingStore {
        inner: inner.clone(),
        attempted: StdMutex::new(Vec::new()),
    });
    let service = EmailOtpService::new(store.clone());
    let outbox = Outbox::default();
    let requested = block_on(service.request("a@b.co", "signin", &outbox)).unwrap();

    assert_eq!(
        block_on(service.verify("ghost@b.co", "signin", "123456")).unwrap(),
        VerifyOtpResult::Invalid
    );
    {
        let attempted = store.attempted.lock().unwrap();
        assert_eq!(attempted.len(), 1);
        assert_ne!(attempted[0], requested.id);
    }
    assert_eq!(
        block_on(inner.find_active("a@b.co", "signin"))
            .unwrap()
            .unwrap()
            .attempts,
        0
    );

    let code = outbox.code(0);
    let wrong = if code == "000000" { "111111" } else { "000000" };
    assert_eq!(
        block_on(service.verify("a@b.co", "signin", wrong)).unwrap(),
        VerifyOtpResult::Invalid
    );
    {
        let attempted = store.attempted.lock().unwrap();
        assert_eq!(attempted.len(), 2);
        assert_eq!(attempted[1], requested.id);
    }
    assert_eq!(
        block_on(inner.find_active("a@b.co", "signin"))
            .unwrap()
            .unwrap()
            .attempts,
        1
    );
    assert_eq!(
        block_on(service.verify("a@b.co", "signin", &code)).unwrap(),
        VerifyOtpResult::Success
    );
}

#[test]
fn scopes_codes_by_purpose() {
    let setup = Setup::new(|s| s);
    setup.request("a@b.co", "signin").unwrap();
    let code = setup.outbox.code(0);
    assert_eq!(
        setup.verify("a@b.co", "step-up", &code),
        VerifyOtpResult::Invalid
    );
    assert_eq!(
        setup.verify("a@b.co", "signin", &code),
        VerifyOtpResult::Success
    );
}

fn wrong_code(setup: &Setup) -> &'static str {
    if setup.outbox.code(0) == "000000" {
        "111111"
    } else {
        "000000"
    }
}

#[test]
fn locks_the_code_when_the_budget_is_spent_then_reports_invalid() {
    let setup = Setup::new(|s| s.with_max_attempts(3));
    setup.request("a@b.co", "signin").unwrap();
    let wrong = wrong_code(&setup);
    assert_eq!(
        setup.verify("a@b.co", "signin", wrong),
        VerifyOtpResult::Invalid
    );
    assert_eq!(
        setup.verify("a@b.co", "signin", wrong),
        VerifyOtpResult::Invalid
    );
    assert_eq!(
        setup.verify("a@b.co", "signin", wrong),
        VerifyOtpResult::Locked
    );
    assert_eq!(
        setup.verify("a@b.co", "signin", &setup.outbox.code(0)),
        VerifyOtpResult::Invalid
    );
}

#[test]
fn accepts_the_right_code_on_the_last_budgeted_attempt() {
    let setup = Setup::new(|s| s.with_max_attempts(3));
    setup.request("a@b.co", "signin").unwrap();
    let wrong = wrong_code(&setup);
    setup.verify("a@b.co", "signin", wrong);
    setup.verify("a@b.co", "signin", wrong);
    assert_eq!(
        setup.verify("a@b.co", "signin", &setup.outbox.code(0)),
        VerifyOtpResult::Success
    );
}

#[test]
fn bounds_concurrent_wrong_guesses_to_the_attempt_budget() {
    let setup = Setup::new(|s| s.with_max_attempts(3));
    setup.request("a@b.co", "signin").unwrap();
    let real = setup.outbox.code(0);
    let guesses: Vec<String> = (1..=8)
        .map(|n| format!("90000{n}"))
        .filter(|g| *g != real)
        .collect();
    let results = block_on(join_all(
        guesses
            .iter()
            .map(|g| setup.service.verify("a@b.co", "signin", g)),
    ));
    let locked = results
        .into_iter()
        .map(Result::unwrap)
        .filter(|r| *r == VerifyOtpResult::Locked)
        .count();
    assert!(locked >= 1);
    assert_eq!(
        setup.verify("a@b.co", "signin", &real),
        VerifyOtpResult::Invalid,
        "the budget must be spent"
    );
}

#[test]
fn reports_expired_for_a_code_past_its_lifetime() {
    let setup = Setup::new(|s| s.with_ttl(Duration::from_secs(60)));
    setup.request("a@b.co", "signin").unwrap();
    setup.clock.advance(Duration::from_millis(60_001));
    assert_eq!(
        setup.verify("a@b.co", "signin", &setup.outbox.code(0)),
        VerifyOtpResult::Expired
    );
}

#[test]
fn re_requesting_invalidates_the_prior_code() {
    let setup = Setup::new(|s| s);
    setup.request("a@b.co", "signin").unwrap();
    setup.request("a@b.co", "signin").unwrap();
    assert_eq!(
        setup.verify("a@b.co", "signin", &setup.outbox.code(0)),
        VerifyOtpResult::Invalid
    );
    assert_eq!(
        setup.verify("a@b.co", "signin", &setup.outbox.code(1)),
        VerifyOtpResult::Success
    );
}

#[test]
fn invalidate_drops_the_active_code_for_the_pair_only() {
    let setup = Setup::new(|s| s);
    setup.request("a@b.co", "signin").unwrap();
    setup.request("a@b.co", "step-up").unwrap();
    block_on(setup.service.invalidate("a@b.co", "signin")).unwrap();
    block_on(setup.service.invalidate("ghost@b.co", "signin")).unwrap();
    assert_eq!(
        setup.verify("a@b.co", "signin", &setup.outbox.code(0)),
        VerifyOtpResult::Invalid
    );
    assert_eq!(
        setup.verify("a@b.co", "step-up", &setup.outbox.code(1)),
        VerifyOtpResult::Success
    );
}

#[test]
fn invalidate_code_drops_one_code_and_spares_a_newer_one() {
    let setup = Setup::new(|s| s);
    let first = setup.request("a@b.co", "signin").unwrap();
    let second = setup.request("a@b.co", "signin").unwrap();
    block_on(setup.service.invalidate_code(&first.id)).unwrap();
    block_on(setup.service.invalidate_code("unknown")).unwrap();
    assert_eq!(
        setup.verify("a@b.co", "signin", &setup.outbox.code(1)),
        VerifyOtpResult::Success
    );
    assert_ne!(second.id, first.id);
}

struct NoInvalidate(Arc<MemoryOtpStore>);

#[async_trait]
impl OtpStore for NoInvalidate {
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
    async fn consume(&self, id: &str) -> Result<bool, IdentityError> {
        self.0.consume(id).await
    }
    async fn invalidate_by_id(&self, id: &str) -> Result<(), IdentityError> {
        self.0.invalidate_by_id(id).await
    }
    async fn invalidate(&self, _: &str, _: &str) -> Result<(), IdentityError> {
        Ok(())
    }
}

#[test]
fn a_successful_verify_retires_an_older_code_overlapping_requests_left_live() {
    let store = Arc::new(MemoryOtpStore::new());
    let clock = ManualClock::new();
    let overlapping =
        EmailOtpService::new(Arc::new(NoInvalidate(store.clone()))).with_clock(clock.clone());
    let outbox = Outbox::default();
    block_on(overlapping.request("a@b.co", "signin", &outbox)).unwrap();
    clock.advance(Duration::from_millis(1));
    block_on(overlapping.request("a@b.co", "signin", &outbox)).unwrap();
    let service = EmailOtpService::new(store).with_clock(clock);
    assert_eq!(
        block_on(service.verify("a@b.co", "signin", &outbox.code(1))).unwrap(),
        VerifyOtpResult::Success
    );
    assert_eq!(
        block_on(service.verify("a@b.co", "signin", &outbox.code(0))).unwrap(),
        VerifyOtpResult::Invalid
    );
}

#[test]
fn hands_delivery_the_stored_records_id() {
    let setup = Setup::new(|s| s);
    let requested = setup.request("a@b.co", "signin").unwrap();
    assert_eq!(setup.outbox.0.lock().unwrap()[0].2, requested.id);
    let active = block_on(setup.store.find_active("a@b.co", "signin"))
        .unwrap()
        .unwrap();
    assert_eq!(active.id, requested.id);
}

#[test]
fn issues_a_different_code_per_request() {
    let setup = Setup::new(|s| s.with_digits(digits(10)));
    setup.request("a@b.co", "signin").unwrap();
    setup.request("a@b.co", "signin").unwrap();
    assert_ne!(setup.outbox.code(0), setup.outbox.code(1));
}

fn limiter(limit: u64) -> Arc<dyn RateLimiter> {
    Arc::new(
        DefaultRateLimiter::new(Arc::new(MemoryRateLimitStore::new()))
            .with_limit(limit)
            .with_window(Duration::from_secs(60)),
    )
}

#[test]
fn throttles_requests_per_purpose_and_email() {
    let setup = Setup::new(|s| s.with_rate_limiter(limiter(2)));
    setup.request("a@b.co", "signin").unwrap();
    setup.request("a@b.co", "signin").unwrap();
    let error = setup.request("a@b.co", "signin").unwrap_err();
    assert_eq!(error.code(), IdentityErrorCode::RateLimited);
    assert!(error.retry_after().is_some());
    assert_eq!(setup.outbox.len(), 2);
    setup.request("a@b.co", "step-up").unwrap();
    setup.request("other@b.co", "signin").unwrap();
    assert_eq!(setup.outbox.len(), 4);
}

#[test]
fn never_blocks_a_throttled_request_in_log_only_mode() {
    let setup = Setup::new(|s| {
        s.with_rate_limiter(limiter(1))
            .with_protection_mode(ProtectionMode::LogOnly)
    });
    setup.request("a@b.co", "signin").unwrap();
    setup.request("a@b.co", "signin").unwrap();
    assert_eq!(setup.outbox.len(), 2);
}

#[derive(Default)]
struct Keys(StdMutex<Vec<String>>);

#[async_trait]
impl RateLimiter for Keys {
    async fn check(&self, key: &str) -> Result<RateLimitResult, IdentityError> {
        self.0.lock().unwrap().push(key.to_owned());
        Ok(RateLimitResult::new(
            true,
            1,
            SystemTime::UNIX_EPOCH,
            Duration::ZERO,
        ))
    }
    async fn reset(&self, _: &str) -> Result<(), IdentityError> {
        Ok(())
    }
}

#[test]
fn checks_the_limiter_under_the_shared_otp_rate_key() {
    let keys = Arc::new(Keys::default());
    let setup = Setup::new(|s| s.with_rate_limiter(keys.clone()));
    setup.request("a@b.co", "signin").unwrap();
    setup.request(" A@B.co ", "step-up").unwrap();
    assert_eq!(
        *keys.0.lock().unwrap(),
        [
            otp_rate_key("signin", "a@b.co"),
            otp_rate_key("step-up", "a@b.co")
        ]
    );
    assert_eq!(otp_rate_key("signin", " Foo@B.co"), "otp:signin:foo@b.co");
}

#[test]
fn treats_casing_variants_of_an_email_as_one_mailbox() {
    let setup = Setup::new(|s| s);
    setup.request("Foo@b.co", "signin").unwrap();
    assert_eq!(
        setup.verify("foo@b.co", "signin", &setup.outbox.code(0)),
        VerifyOtpResult::Success
    );
}

#[test]
fn invalidates_a_prior_code_across_casing_variants() {
    let setup = Setup::new(|s| s);
    setup.request("Foo@b.co", "signin").unwrap();
    setup.request("foo@b.co", "signin").unwrap();
    assert_eq!(
        setup.verify("FOO@B.CO", "signin", &setup.outbox.code(0)),
        VerifyOtpResult::Invalid
    );
    assert_eq!(
        setup.verify("foo@b.co", "signin", &setup.outbox.code(1)),
        VerifyOtpResult::Success
    );
}

#[test]
fn shares_one_throttle_window_across_casing_variants() {
    let setup = Setup::new(|s| s.with_rate_limiter(limiter(2)));
    setup.request("Foo@b.co", "signin").unwrap();
    setup.request("foo@b.co", "signin").unwrap();
    assert_eq!(
        setup.request("FOO@B.CO", "signin").unwrap_err().code(),
        IdentityErrorCode::RateLimited
    );
    assert_eq!(setup.outbox.len(), 2);
}

struct Down;

#[async_trait]
impl RateLimiter for Down {
    async fn check(&self, _: &str) -> Result<RateLimitResult, IdentityError> {
        Err(IdentityError::unexpected("limiter down"))
    }
    async fn reset(&self, _: &str) -> Result<(), IdentityError> {
        Ok(())
    }
}

#[test]
fn fails_closed_when_the_limiter_fails_under_enforcement() {
    let setup = Setup::new(|s| s.with_rate_limiter(Arc::new(Down)));
    let error = setup.request("a@b.co", "signin").unwrap_err();
    assert_eq!(error.code(), IdentityErrorCode::RateLimited);
    assert_eq!(error.message(), "too many code requests");
    assert_eq!(setup.outbox.len(), 0);
    assert_eq!(
        block_on(setup.store.find_active("a@b.co", "signin")).unwrap(),
        None
    );
}

#[test]
fn lets_a_failing_limiter_through_in_log_only_mode() {
    let setup = Setup::new(|s| {
        s.with_rate_limiter(Arc::new(Down))
            .with_protection_mode(ProtectionMode::LogOnly)
    });
    setup.request("a@b.co", "signin").unwrap();
    assert_eq!(setup.outbox.len(), 1);
}

fn record(created_at: u64) -> OtpRecord {
    let at = SystemTime::UNIX_EPOCH + Duration::from_millis(created_at);
    OtpRecord::new(
        random_uuid(),
        "a@b.co",
        "signin",
        "hash",
        SystemTime::now() + Duration::from_secs(60),
        5,
        at,
    )
}

fn active_id(store: &MemoryOtpStore, email: &str, purpose: &str) -> Option<String> {
    block_on(store.find_active(email, purpose))
        .unwrap()
        .map(|r| r.id)
}

#[test]
fn find_active_returns_the_newest_active_record_for_the_pair() {
    let store = MemoryOtpStore::new();
    let older = record(1);
    let newer = record(2);
    let mut other_email = record(3);
    other_email.email = "x@b.co".into();
    let mut other_purpose = record(3);
    other_purpose.purpose = "step-up".into();
    for r in [older, newer.clone(), other_email, other_purpose] {
        block_on(store.create(r)).unwrap();
    }
    assert_eq!(active_id(&store, "a@b.co", "signin"), Some(newer.id));
    assert_eq!(active_id(&store, "ghost@b.co", "signin"), None);
}

#[test]
fn find_active_breaks_created_at_ties_by_the_later_insert() {
    let store = MemoryOtpStore::new();
    let first = record(5);
    let second = record(5);
    block_on(store.create(first)).unwrap();
    block_on(store.create(second.clone())).unwrap();
    assert_eq!(active_id(&store, "a@b.co", "signin"), Some(second.id));
}

#[test]
fn consume_deactivates_one_record() {
    let store = MemoryOtpStore::new();
    let r = record(1);
    block_on(store.create(r.clone())).unwrap();
    assert!(block_on(store.consume(&r.id)).unwrap());
    assert_eq!(active_id(&store, "a@b.co", "signin"), None);
}

#[test]
fn consume_retires_older_records_for_the_pair_only() {
    let store = MemoryOtpStore::new();
    let oldest = record(1);
    let claimed = record(2);
    let newer = record(3);
    let mut other_email = record(1);
    other_email.email = "x@b.co".into();
    let mut other_purpose = record(1);
    other_purpose.purpose = "step-up".into();
    for r in [
        oldest.clone(),
        claimed.clone(),
        newer.clone(),
        other_email.clone(),
        other_purpose.clone(),
    ] {
        block_on(store.create(r)).unwrap();
    }
    assert!(block_on(store.consume(&claimed.id)).unwrap());
    assert!(!block_on(store.consume(&oldest.id)).unwrap());
    assert_eq!(active_id(&store, "a@b.co", "signin"), Some(newer.id));
    assert_eq!(active_id(&store, "x@b.co", "signin"), Some(other_email.id));
    assert_eq!(
        active_id(&store, "a@b.co", "step-up"),
        Some(other_purpose.id)
    );
}

#[test]
fn a_consume_that_claims_nothing_retires_nothing() {
    let store = MemoryOtpStore::new();
    let older = record(1);
    let discarded = record(2);
    block_on(store.create(older.clone())).unwrap();
    block_on(store.create(discarded.clone())).unwrap();
    block_on(store.invalidate_by_id(&discarded.id)).unwrap();
    assert!(!block_on(store.consume(&discarded.id)).unwrap());
    assert_eq!(active_id(&store, "a@b.co", "signin"), Some(older.id));
}

#[test]
fn invalidate_by_id_deactivates_one_record() {
    let store = MemoryOtpStore::new();
    let older = record(1);
    let newer = record(2);
    block_on(store.create(older.clone())).unwrap();
    block_on(store.create(newer.clone())).unwrap();
    block_on(store.invalidate_by_id(&older.id)).unwrap();
    assert_eq!(
        active_id(&store, "a@b.co", "signin"),
        Some(newer.id.clone())
    );
    block_on(store.invalidate_by_id("missing")).unwrap();
    assert_eq!(active_id(&store, "a@b.co", "signin"), Some(newer.id));
}

#[test]
fn invalidate_deactivates_every_record_for_the_pair_only() {
    let store = MemoryOtpStore::new();
    block_on(store.create(record(1))).unwrap();
    block_on(store.create(record(2))).unwrap();
    let mut other = record(1);
    other.email = "x@b.co".into();
    block_on(store.create(other.clone())).unwrap();
    block_on(store.invalidate("a@b.co", "signin")).unwrap();
    assert_eq!(active_id(&store, "a@b.co", "signin"), None);
    assert_eq!(active_id(&store, "x@b.co", "signin"), Some(other.id));
}

#[test]
fn record_attempt_increments_and_answers_zero_for_an_unknown_id() {
    let store = MemoryOtpStore::new();
    let r = record(1);
    block_on(store.create(r.clone())).unwrap();
    assert_eq!(block_on(store.record_attempt(&r.id)).unwrap(), 1);
    assert_eq!(block_on(store.record_attempt(&r.id)).unwrap(), 2);
    assert_eq!(
        block_on(store.find_active("a@b.co", "signin"))
            .unwrap()
            .unwrap()
            .attempts,
        2
    );
    assert_eq!(block_on(store.record_attempt("missing")).unwrap(), 0);
}

#[test]
fn still_returns_an_expired_record() {
    let store = MemoryOtpStore::new();
    let mut r = record(1);
    r.expires_at = SystemTime::now() - Duration::from_millis(1);
    block_on(store.create(r.clone())).unwrap();
    assert_eq!(active_id(&store, "a@b.co", "signin"), Some(r.id));
}

#[test]
fn a_never_expiring_code_does_not_overflow_the_clock() {
    let setup = Setup::new(|service| service.with_ttl(Duration::MAX));
    let requested = setup.request("a@example.com", "signin").unwrap();
    assert!(requested.expires_at > setup.clock.now() + Duration::from_secs(50 * 365 * 24 * 3600));
    let code = setup.outbox.0.lock().unwrap()[0].0.clone();
    assert_eq!(
        setup.verify("a@example.com", "signin", &code),
        VerifyOtpResult::Success
    );
}
