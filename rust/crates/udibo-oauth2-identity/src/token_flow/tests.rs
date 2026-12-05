use std::sync::atomic::{AtomicUsize, Ordering};

use futures_executor::block_on;
use futures_util::future::join_all;
use serde_json::json;

use super::*;
use crate::test_support::ManualClock;

const HOUR: Duration = Duration::from_secs(3600);

fn setup() -> (
    Arc<MemoryTokenFlowStore>,
    TokenFlowService,
    Arc<ManualClock>,
) {
    let store = Arc::new(MemoryTokenFlowStore::new());
    let clock = ManualClock::new();
    let tokens = TokenFlowService::new(store.clone()).with_clock(clock.clone());
    (store, tokens, clock)
}

fn create(tokens: &TokenFlowService, options: CreateTokenOptions) -> String {
    block_on(tokens.create(options))
        .unwrap()
        .token
        .expose_secret()
        .to_owned()
}

fn subject(resolved: Option<ResolvedToken>) -> Option<String> {
    resolved.map(|resolved| resolved.subject)
}

#[test]
fn stores_only_the_token_hash() {
    let (store, tokens, _) = setup();
    let token = create(
        &tokens,
        CreateTokenOptions::new(TokenPurpose::PASSWORD_RESET, "u1", HOUR),
    );
    assert_eq!(block_on(store.get(&token)).unwrap(), None);
    assert!(block_on(store.get(&sha256_hash(&token))).unwrap().is_some());
}

#[test]
fn validates_idempotently_then_consumes_once() {
    let (_, tokens, _) = setup();
    let data = json!({"email": "a@b.co"}).as_object().cloned().unwrap();
    let token = create(
        &tokens,
        CreateTokenOptions::new(TokenPurpose::PASSWORD_RESET, "u1", HOUR).with_data(data),
    );
    for _ in 0..2 {
        let validated = block_on(tokens.validate(TokenPurpose::PASSWORD_RESET, &token)).unwrap();
        assert_eq!(subject(validated).as_deref(), Some("u1"));
    }
    let consumed = block_on(tokens.consume(TokenPurpose::PASSWORD_RESET, &token))
        .unwrap()
        .unwrap();
    assert_eq!(consumed.subject, "u1");
    assert_eq!(consumed.data.unwrap().get("email"), Some(&json!("a@b.co")));
    assert_eq!(
        block_on(tokens.consume(TokenPurpose::PASSWORD_RESET, &token)).unwrap(),
        None
    );
    assert_eq!(
        block_on(tokens.validate(TokenPurpose::PASSWORD_RESET, &token)).unwrap(),
        None
    );
}

#[test]
fn hands_the_token_to_exactly_one_of_two_racing_consumers() {
    let (_, tokens, _) = setup();
    let token = create(
        &tokens,
        CreateTokenOptions::new(TokenPurpose::PASSWORD_RESET, "u1", HOUR),
    );
    let results = block_on(join_all([
        tokens.consume(TokenPurpose::PASSWORD_RESET, &token),
        tokens.consume(TokenPurpose::PASSWORD_RESET, &token),
    ]));
    assert_eq!(
        results
            .into_iter()
            .filter(|r| matches!(r, Ok(Some(_))))
            .count(),
        1
    );
}

#[test]
fn reports_success_only_for_the_claiming_mark_consumed() {
    let store = MemoryTokenFlowStore::new();
    let now = SystemTime::now();
    block_on(store.save(TokenFlowRecord::new(
        "hash",
        TokenPurpose::PASSWORD_RESET,
        "u1",
        now + HOUR,
        now,
    )))
    .unwrap();
    assert!(block_on(store.mark_consumed("hash", now)).unwrap());
    assert!(!block_on(store.mark_consumed("hash", now)).unwrap());
    assert!(!block_on(store.mark_consumed("unknown", now)).unwrap());
}

#[test]
fn rejects_unknown_wrong_purpose_and_expired_tokens() {
    let (_, tokens, clock) = setup();
    assert_eq!(
        block_on(tokens.consume(TokenPurpose::PASSWORD_RESET, "nope")).unwrap(),
        None
    );

    let token = create(
        &tokens,
        CreateTokenOptions::new(TokenPurpose::EMAIL_VERIFICATION, "u2", HOUR),
    );
    assert_eq!(
        block_on(tokens.consume(TokenPurpose::PASSWORD_RESET, &token)).unwrap(),
        None
    );
    let validated = block_on(tokens.validate(TokenPurpose::EMAIL_VERIFICATION, &token)).unwrap();
    assert_eq!(subject(validated).as_deref(), Some("u2"));

    let expired = create(
        &tokens,
        CreateTokenOptions::new(
            TokenPurpose::EMAIL_VERIFICATION,
            "u3",
            Duration::from_secs(1),
        ),
    );
    clock.advance(Duration::from_secs(2));
    assert_eq!(
        block_on(tokens.consume(TokenPurpose::EMAIL_VERIFICATION, &expired)).unwrap(),
        None
    );
}

#[test]
fn treats_a_token_as_expired_at_its_expiry() {
    let (_, tokens, clock) = setup();
    let token = create(
        &tokens,
        CreateTokenOptions::new(TokenPurpose::SIGN_IN, "u1", HOUR),
    );
    clock.advance(HOUR);
    assert_eq!(
        block_on(tokens.inspect(TokenPurpose::SIGN_IN, &token)).unwrap(),
        TokenStatus::Expired
    );
}

#[test]
fn inspect_distinguishes_valid_invalid_expired_and_consumed() {
    let (_, tokens, clock) = setup();
    let data = json!({"email": "a@b.co"}).as_object().cloned().unwrap();
    let token = create(
        &tokens,
        CreateTokenOptions::new(TokenPurpose::EMAIL_VERIFICATION, "u1", HOUR)
            .with_data(data.clone()),
    );
    assert_eq!(
        block_on(tokens.inspect(TokenPurpose::EMAIL_VERIFICATION, &token)).unwrap(),
        TokenStatus::Valid(ResolvedToken {
            subject: "u1".into(),
            data: Some(data)
        })
    );
    assert_eq!(
        block_on(tokens.inspect(TokenPurpose::EMAIL_VERIFICATION, "nope")).unwrap(),
        TokenStatus::Invalid
    );
    assert_eq!(
        block_on(tokens.inspect(TokenPurpose::PASSWORD_RESET, &token)).unwrap(),
        TokenStatus::Invalid
    );

    let expired = create(
        &tokens,
        CreateTokenOptions::new(
            TokenPurpose::EMAIL_VERIFICATION,
            "u2",
            Duration::from_secs(1),
        ),
    );
    block_on(tokens.consume(TokenPurpose::EMAIL_VERIFICATION, &token)).unwrap();
    clock.advance(Duration::from_secs(2));
    assert_eq!(
        block_on(tokens.inspect(TokenPurpose::EMAIL_VERIFICATION, &expired)).unwrap(),
        TokenStatus::Expired
    );
    let status = block_on(tokens.inspect(TokenPurpose::EMAIL_VERIFICATION, &token)).unwrap();
    assert_eq!(status, TokenStatus::Consumed);
    assert_eq!(status.as_str(), "consumed");
}

#[test]
fn issues_distinct_tokens_and_can_invalidate_prior_ones() {
    let (_, tokens, _) = setup();
    let a = create(
        &tokens,
        CreateTokenOptions::new(TokenPurpose::PASSWORD_RESET, "u1", HOUR),
    );
    let b = create(
        &tokens,
        CreateTokenOptions::new(TokenPurpose::PASSWORD_RESET, "u1", HOUR).invalidating_existing(),
    );
    assert_ne!(a, b);
    assert_eq!(
        block_on(tokens.consume(TokenPurpose::PASSWORD_RESET, &a)).unwrap(),
        None
    );
    let consumed = block_on(tokens.consume(TokenPurpose::PASSWORD_RESET, &b)).unwrap();
    assert_eq!(subject(consumed).as_deref(), Some("u1"));
}

#[test]
fn leaves_one_live_link_when_creates_that_invalidate_race() {
    let (_, tokens, _) = setup();
    let created = block_on(join_all((0..4).map(|_| {
        tokens.create(
            CreateTokenOptions::new(TokenPurpose::PASSWORD_RESET, "u1", HOUR)
                .invalidating_existing(),
        )
    })));
    let live = created
        .into_iter()
        .map(Result::unwrap)
        .filter(|created| {
            block_on(tokens.validate(TokenPurpose::PASSWORD_RESET, created.token.expose_secret()))
                .unwrap()
                .is_some()
        })
        .count();
    assert_eq!(live, 1);
}

#[derive(Default)]
struct Counting {
    backing: MemoryTokenFlowStore,
    saves: AtomicUsize,
    deletes: AtomicUsize,
    replaces: AtomicUsize,
}

#[async_trait]
impl TokenFlowStore for Counting {
    async fn save(&self, record: TokenFlowRecord) -> Result<(), IdentityError> {
        self.saves.fetch_add(1, Ordering::SeqCst);
        self.backing.save(record).await
    }

    async fn get(&self, token_hash: &str) -> Result<Option<TokenFlowRecord>, IdentityError> {
        self.backing.get(token_hash).await
    }

    async fn mark_consumed(&self, token_hash: &str, at: SystemTime) -> Result<bool, IdentityError> {
        self.backing.mark_consumed(token_hash, at).await
    }

    async fn delete_by_subject(&self, purpose: &str, subject: &str) -> Result<(), IdentityError> {
        self.deletes.fetch_add(1, Ordering::SeqCst);
        self.backing.delete_by_subject(purpose, subject).await
    }

    async fn replace_pending(&self, record: TokenFlowRecord) -> Result<(), IdentityError> {
        self.replaces.fetch_add(1, Ordering::SeqCst);
        self.backing.replace_pending(record).await
    }
}

#[test]
fn replaces_pending_tokens_in_one_replace_pending_call() {
    let store = Arc::new(Counting::default());
    let tokens = TokenFlowService::new(store.clone());
    let token = create(
        &tokens,
        CreateTokenOptions::new(TokenPurpose::PASSWORD_RESET, "u1", HOUR).invalidating_existing(),
    );
    assert_eq!(store.replaces.load(Ordering::SeqCst), 1);
    assert_eq!(
        store.deletes.load(Ordering::SeqCst),
        0,
        "a separate delete reopens the race"
    );
    assert_eq!(store.saves.load(Ordering::SeqCst), 0);
    let validated = block_on(tokens.validate(TokenPurpose::PASSWORD_RESET, &token)).unwrap();
    assert_eq!(subject(validated).as_deref(), Some("u1"));
}

#[test]
fn invalidate_drops_the_subjects_pending_tokens_for_that_purpose_only() {
    let (_, tokens, _) = setup();
    let reset = create(
        &tokens,
        CreateTokenOptions::new(TokenPurpose::PASSWORD_RESET, "u1", HOUR),
    );
    let link = create(
        &tokens,
        CreateTokenOptions::new(TokenPurpose::SIGN_IN, "u1", HOUR),
    );
    let other_user = create(
        &tokens,
        CreateTokenOptions::new(TokenPurpose::SIGN_IN, "u2", HOUR),
    );
    block_on(tokens.invalidate(TokenPurpose::SIGN_IN, "u1")).unwrap();
    assert_eq!(
        block_on(tokens.consume(TokenPurpose::SIGN_IN, &link)).unwrap(),
        None
    );
    assert_eq!(
        subject(block_on(tokens.consume(TokenPurpose::SIGN_IN, &other_user)).unwrap()).as_deref(),
        Some("u2")
    );
    assert_eq!(
        subject(block_on(tokens.consume(TokenPurpose::PASSWORD_RESET, &reset)).unwrap()).as_deref(),
        Some("u1")
    );
}

#[test]
fn a_never_expiring_token_does_not_overflow_the_clock() {
    let (_store, tokens, clock) = setup();
    let token = create(
        &tokens,
        CreateTokenOptions::new(TokenPurpose::PASSWORD_RESET, "u1", Duration::MAX),
    );
    clock.advance(Duration::from_secs(10 * 365 * 24 * 3600));
    assert_eq!(
        subject(block_on(tokens.validate(TokenPurpose::PASSWORD_RESET, &token)).unwrap()),
        Some("u1".to_owned())
    );
}
