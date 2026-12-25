//! Ported from `typescript/src/identity/service.test.ts` and
//! `partial-failures.test.ts`.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use futures_executor::block_on;
use udibo_oauth2::client::Sleep;
use udibo_oauth2::models::User;

use super::*;
use crate::delivery::{CodeDeliveryHook, CodeDeliveryMessage, DeliveryHook, DeliveryMessage};
use crate::lockout::{DefaultAccountLockout, MemoryLockoutStore};
use crate::rate_limit::{DefaultRateLimiter, MemoryRateLimitStore};
use crate::test_support::ManualClock;
use crate::token_flow::{MemoryTokenFlowStore, TokenFlowRecord, TokenFlowStore, TokenPurpose};

mod basics;
mod cancel_safety;
mod concurrent_lockout;
mod events;
mod lockout;
mod mailed;
mod misconfiguration;
mod not_checked;
mod partial_failures;
mod passwordless;
mod protections;
mod rehash;
mod resolver;
mod stored_address;
mod timing;
mod upgrade;

pub(super) type BoxFut<T> = Pin<Box<dyn Future<Output = T> + Send>>;
pub(super) type Hook<A, R> =
    Arc<dyn Fn(A) -> BoxFut<Option<Result<R, IdentityError>>> + Send + Sync>;

pub(super) type ReplaceArgs = (
    String,
    Option<PasswordCredential>,
    PasswordCredential,
    ReplaceCredentialBinding,
);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct TestUser {
    pub(super) id: String,
    pub(super) email: Option<String>,
    pub(super) username: Option<String>,
}

impl User for TestUser {
    fn id(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.id)
    }
}

use std::borrow::Cow;

#[derive(Clone, Debug, Default)]
pub(super) struct Profile {
    pub(super) email: Option<String>,
    pub(super) username: Option<String>,
}

pub(super) fn email(email: &str) -> Profile {
    Profile {
        email: Some(email.to_owned()),
        username: None,
    }
}

pub(super) fn email_and_username(email: &str, username: &str) -> Profile {
    Profile {
        email: Some(email.to_owned()),
        username: Some(username.to_owned()),
    }
}

pub(super) fn username(username: &str) -> Profile {
    Profile {
        email: None,
        username: Some(username.to_owned()),
    }
}

#[derive(Default)]
pub(super) struct State {
    pub(super) by_id: HashMap<String, TestUser>,
    pub(super) email_to_id: HashMap<String, String>,
    pub(super) username_to_id: HashMap<String, String>,
    pub(super) creds: HashMap<String, PasswordCredential>,
    pub(super) legacy: HashMap<String, String>,
    pub(super) verified: Vec<String>,
    pub(super) seq: u32,
}

/// Overrides for single store methods. A hook answering `None` falls
/// through to the in-memory behavior, after whatever it awaited.
#[derive(Default, Clone)]
pub(super) struct Hooks {
    pub(super) find_by_identifier: Option<Hook<String, Option<TestUser>>>,
    pub(super) find_by_email: Option<Hook<String, Option<TestUser>>>,
    pub(super) email_of: Option<Hook<TestUser, Option<String>>>,
    pub(super) get_credential: Option<Hook<String, Option<PasswordCredential>>>,
    pub(super) reset_credential: Option<Hook<(String, PasswordCredential), u64>>,
    pub(super) replace_credential: Option<Hook<ReplaceArgs, bool>>,
    pub(super) mark_email_verified: Option<Hook<(String, Option<String>), ()>>,
    pub(super) get_legacy_credential: Option<Hook<String, Option<String>>>,
}

/// The in-memory application store of the TypeScript tests' `makeStore`.
#[derive(Default)]
pub(super) struct Store {
    pub(super) state: Mutex<State>,
    pub(super) hooks: Mutex<Hooks>,
}

impl Store {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub(super) fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    pub(super) fn hooks(&self) -> std::sync::MutexGuard<'_, Hooks> {
        self.hooks.lock().unwrap()
    }

    pub(super) fn verified(&self) -> Vec<String> {
        self.state().verified.clone()
    }

    pub(super) fn credential(&self, user_id: &str) -> Option<PasswordCredential> {
        self.state().creds.get(user_id).cloned()
    }

    pub(super) fn set_legacy(&self, user_id: &str, hash: &str) {
        self.state()
            .legacy
            .insert(user_id.to_owned(), hash.to_owned());
    }

    pub(super) fn remove_credential(&self, user_id: &str) {
        self.state().creds.remove(user_id);
    }

    pub(super) fn change_email(&self, user_id: &str, email: &str) {
        let mut state = self.state();
        let old = state.by_id.get(user_id).and_then(|user| user.email.clone());
        if let Some(old) = old {
            state.email_to_id.remove(&old);
        }
        if let Some(user) = state.by_id.get_mut(user_id) {
            user.email = Some(email.to_owned());
        }
        state
            .email_to_id
            .insert(email.to_owned(), user_id.to_owned());
    }

    /// The in-memory compare-and-set, for hooks that wrap it.
    pub(super) fn replace_default(
        &self,
        user_id: &str,
        expected: Option<&PasswordCredential>,
        credential: PasswordCredential,
        binding: &ReplaceCredentialBinding,
    ) -> bool {
        let mut state = self.state();
        if let Some(bound) = &binding.legacy_credential
            && state.legacy.get(user_id) != Some(bound)
        {
            return false;
        }
        if state.creds.get(user_id) != expected {
            return false;
        }
        state.creds.insert(user_id.to_owned(), credential);
        true
    }

    /// `importUser`: a user with an imported hash and no native credential.
    pub(super) fn import_user(&self, email: &str, phc: &str) -> String {
        let id = {
            let mut state = self.state();
            state.seq += 1;
            format!("u{}", state.seq)
        };
        self.insert(
            TestUser {
                id: id.clone(),
                email: Some(email.to_owned()),
                username: None,
            },
            None,
        );
        self.set_legacy(&id, phc);
        id
    }

    pub(super) fn legacy(&self, user_id: &str) -> Option<String> {
        self.state().legacy.get(user_id).cloned()
    }

    /// Adds a user directly, as an import would.
    pub(super) fn insert(&self, user: TestUser, credential: Option<PasswordCredential>) {
        let mut state = self.state();
        if let Some(email) = &user.email {
            state.email_to_id.insert(email.clone(), user.id.clone());
        }
        if let Some(username) = &user.username {
            state
                .username_to_id
                .insert(username.clone(), user.id.clone());
        }
        if let Some(credential) = credential {
            state.creds.insert(user.id.clone(), credential);
        }
        state.by_id.insert(user.id.clone(), user);
    }
}

#[async_trait]
impl IdentityUserStore for Store {
    type User = TestUser;
    type Profile = Profile;

    async fn create(
        &self,
        profile: Profile,
        credential: PasswordCredential,
    ) -> Result<TestUser, IdentityError> {
        let mut state = self.state();
        state.seq += 1;
        let user = TestUser {
            id: format!("u{}", state.seq),
            email: profile.email,
            username: profile.username,
        };
        drop(state);
        self.insert(user.clone(), Some(credential));
        Ok(user)
    }

    async fn find_by_identifier(
        &self,
        identifier: &str,
    ) -> Result<Option<TestUser>, IdentityError> {
        let hook = self.hooks().find_by_identifier.clone();
        if let Some(hook) = hook
            && let Some(result) = hook(identifier.to_owned()).await
        {
            return result;
        }
        let state = self.state();
        let id = state
            .email_to_id
            .get(identifier)
            .or_else(|| state.username_to_id.get(identifier));
        Ok(id.and_then(|id| state.by_id.get(id)).cloned())
    }

    async fn find_by_email(&self, email: &str) -> Result<Option<TestUser>, IdentityError> {
        let hook = self.hooks().find_by_email.clone();
        if let Some(hook) = hook
            && let Some(result) = hook(email.to_owned()).await
        {
            return result;
        }
        let state = self.state();
        Ok(state
            .email_to_id
            .get(email)
            .and_then(|id| state.by_id.get(id))
            .cloned())
    }

    async fn email_of(&self, user: &TestUser) -> Result<Option<String>, IdentityError> {
        let hook = self.hooks().email_of.clone();
        if let Some(hook) = hook
            && let Some(result) = hook(user.clone()).await
        {
            return result;
        }
        Ok(self
            .state()
            .by_id
            .get(&user.id)
            .and_then(|user| user.email.clone()))
    }

    async fn get_credential(
        &self,
        user_id: &str,
    ) -> Result<Option<PasswordCredential>, IdentityError> {
        let hook = self.hooks().get_credential.clone();
        if let Some(hook) = hook
            && let Some(result) = hook(user_id.to_owned()).await
        {
            return result;
        }
        Ok(self.credential(user_id))
    }

    async fn set_credential(
        &self,
        user_id: &str,
        credential: PasswordCredential,
    ) -> Result<(), IdentityError> {
        self.state().creds.insert(user_id.to_owned(), credential);
        Ok(())
    }

    async fn reset_credential(
        &self,
        user_id: &str,
        credential: PasswordCredential,
    ) -> Result<u64, IdentityError> {
        let hook = self.hooks().reset_credential.clone();
        if let Some(hook) = hook
            && let Some(result) = hook((user_id.to_owned(), credential.clone())).await
        {
            return result;
        }
        let mut state = self.state();
        state.creds.insert(user_id.to_owned(), credential);
        state.legacy.remove(user_id);
        Ok(0)
    }

    async fn replace_credential(
        &self,
        user_id: &str,
        expected: Option<&PasswordCredential>,
        credential: PasswordCredential,
        binding: ReplaceCredentialBinding,
    ) -> Result<bool, IdentityError> {
        let hook = self.hooks().replace_credential.clone();
        if let Some(hook) = hook
            && let Some(result) = hook((
                user_id.to_owned(),
                expected.cloned(),
                credential.clone(),
                binding.clone(),
            ))
            .await
        {
            return result;
        }
        Ok(self.replace_default(user_id, expected, credential, &binding))
    }

    async fn mark_email_verified(
        &self,
        user_id: &str,
        email: Option<&str>,
    ) -> Result<(), IdentityError> {
        let hook = self.hooks().mark_email_verified.clone();
        if let Some(hook) = hook
            && let Some(result) = hook((user_id.to_owned(), email.map(str::to_owned))).await
        {
            return result;
        }
        let mut state = self.state();
        let Some(user) = state.by_id.get(user_id) else {
            return Ok(());
        };
        if email.is_some() && user.email.as_deref() != email {
            return Ok(());
        }
        if !state.verified.iter().any(|id| id == user_id) {
            state.verified.push(user_id.to_owned());
        }
        Ok(())
    }

    async fn get_legacy_credential(&self, user_id: &str) -> Result<Option<String>, IdentityError> {
        let hook = self.hooks().get_legacy_credential.clone();
        if let Some(hook) = hook
            && let Some(result) = hook(user_id.to_owned()).await
        {
            return result;
        }
        Ok(self.state().legacy.get(user_id).cloned())
    }

    async fn clear_legacy_credential(&self, user_id: &str) -> Result<(), IdentityError> {
        self.state().legacy.remove(user_id);
        Ok(())
    }
}

/// Wraps an async closure as a [`Hook`].
pub(super) fn hook<A, R, F, Fut>(f: F) -> Option<Hook<A, R>>
where
    F: Fn(A) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Option<Result<R, IdentityError>>> + Send + 'static,
{
    Some(Arc::new(move |args| Box::pin(f(args))))
}

pub(super) fn failure(message: &str) -> IdentityError {
    IdentityError::unexpected(message.to_owned()).with_message(message)
}

/// Yields `times` times, standing in for TypeScript's `delay` under fake
/// time: concurrent futures interleave at each yield.
pub(super) async fn pause(times: usize) {
    for _ in 0..times {
        let mut yielded = false;
        std::future::poll_fn(|context| {
            if yielded {
                Poll::Ready(())
            } else {
                yielded = true;
                context.waker().wake_by_ref();
                Poll::Pending
            }
        })
        .await;
    }
}

/// A [`Sleep`] that records each wait and returns at once.
pub(super) fn recording_sleep() -> (Sleep, Arc<Mutex<Vec<Duration>>>) {
    let waits = Arc::new(Mutex::new(Vec::new()));
    let recorded = waits.clone();
    let sleep: Sleep = Arc::new(move |duration| {
        recorded.lock().unwrap().push(duration);
        Box::pin(async {})
    });
    (sleep, waits)
}

/// A [`Sleep`] that blocks the thread, for wall-clock timing tests.
pub(super) fn thread_sleep() -> Sleep {
    Arc::new(|duration| {
        std::thread::sleep(duration);
        Box::pin(async {})
    })
}

pub(super) fn no_sleep() -> Sleep {
    recording_sleep().0
}

#[derive(Clone, Default)]
pub(super) struct Events(Arc<Mutex<Vec<IdentityEvent>>>);

impl Events {
    pub(super) fn hook(&self) -> Arc<dyn IdentityEventHook> {
        let events = self.0.clone();
        Arc::new(move |event: &IdentityEvent| events.lock().unwrap().push(event.clone()))
    }

    pub(super) fn all(&self) -> Vec<IdentityEvent> {
        self.0.lock().unwrap().clone()
    }

    pub(super) fn of(&self, kind: &str) -> Vec<IdentityEvent> {
        self.all()
            .into_iter()
            .filter(|event| event.kind() == kind)
            .collect()
    }

    pub(super) fn last(&self, kind: &str) -> IdentityEvent {
        self.of(kind)
            .pop()
            .unwrap_or_else(|| panic!("expected a {kind} event"))
    }

    pub(super) fn kinds(&self) -> Vec<&'static str> {
        self.all().iter().map(IdentityEvent::kind).collect()
    }
}

/// Records every message a link hook gets.
#[derive(Clone, Default)]
pub(super) struct Outbox(Arc<Mutex<Vec<DeliveryMessage>>>);

impl Outbox {
    pub(super) fn hook(&self) -> Arc<dyn DeliveryHook> {
        let sent = self.0.clone();
        Arc::new(move |message: &DeliveryMessage| {
            sent.lock().unwrap().push(message.clone());
            Ok(())
        })
    }

    pub(super) fn failing(&self, error: &'static str) -> Arc<dyn DeliveryHook> {
        let sent = self.0.clone();
        Arc::new(move |message: &DeliveryMessage| {
            sent.lock().unwrap().push(message.clone());
            Err(failure(error))
        })
    }

    pub(super) fn all(&self) -> Vec<DeliveryMessage> {
        self.0.lock().unwrap().clone()
    }

    pub(super) fn len(&self) -> usize {
        self.0.lock().unwrap().len()
    }

    pub(super) fn token(&self, index: usize) -> String {
        self.0.lock().unwrap()[index]
            .token
            .expose_secret()
            .to_owned()
    }
}

/// Records every code the code hook gets.
#[derive(Clone, Default)]
pub(super) struct CodeOutbox(Arc<Mutex<Vec<CodeDeliveryMessage>>>);

impl CodeOutbox {
    pub(super) fn hook(&self) -> Arc<dyn CodeDeliveryHook> {
        let sent = self.0.clone();
        Arc::new(move |message: &CodeDeliveryMessage| {
            sent.lock().unwrap().push(message.clone());
            Ok(())
        })
    }

    pub(super) fn all(&self) -> Vec<CodeDeliveryMessage> {
        self.0.lock().unwrap().clone()
    }
}

/// A fast hasher (1 000 iterations) so tests do not spend 600 000 PBKDF2
/// rounds per hash; the work factor is not under test here.
pub(super) fn fast_passwords() -> Arc<dyn PasswordHasher> {
    Arc::new(PasswordIdentityService::new().with_iterations(NonZeroU32::new(1_000).unwrap()))
}

pub(super) fn tokens() -> TokenFlowService {
    TokenFlowService::new(Arc::new(MemoryTokenFlowStore::new()))
}

pub(super) fn tokens_on(clock: &Arc<ManualClock>) -> TokenFlowService {
    TokenFlowService::new(Arc::new(MemoryTokenFlowStore::new())).with_clock(clock.clone())
}

pub(super) fn limiter(limit: u64) -> Arc<dyn RateLimiter> {
    Arc::new(
        DefaultRateLimiter::new(Arc::new(MemoryRateLimitStore::new()))
            .with_limit(limit)
            .with_window(Duration::from_secs(60)),
    )
}

/// `serviceWithoutSignInFloor`: the floor off, a fast hasher.
pub(super) fn builder(store: &Arc<Store>) -> IdentityServiceBuilder<Store> {
    IdentityService::builder(store.clone(), no_sleep())
        .failed_sign_in_floor(Duration::ZERO)
        .passwords(fast_passwords())
}

pub(super) fn hooks() -> DeliveryHooks {
    DeliveryHooks::default()
}

pub(super) fn run<T>(future: impl Future<Output = T>) -> T {
    block_on(future)
}

#[derive(Clone, Default)]
pub(super) struct Faults(Arc<Mutex<HashSet<&'static str>>>);

impl Faults {
    pub(super) fn add(&self, fault: &'static str) {
        self.0.lock().unwrap().insert(fault);
    }

    pub(super) fn remove(&self, fault: &'static str) {
        self.0.lock().unwrap().remove(fault);
    }

    pub(super) fn check(&self, fault: &'static str) -> Result<(), IdentityError> {
        if self.0.lock().unwrap().contains(fault) {
            return Err(failure(&format!("{fault} failed")));
        }
        Ok(())
    }
}

pub(super) struct FaultyTokens {
    pub(super) inner: MemoryTokenFlowStore,
    pub(super) faults: Faults,
}

#[async_trait]
impl TokenFlowStore for FaultyTokens {
    async fn save(&self, record: TokenFlowRecord) -> Result<(), IdentityError> {
        self.inner.save(record).await
    }

    async fn get(&self, token_hash: &str) -> Result<Option<TokenFlowRecord>, IdentityError> {
        self.inner.get(token_hash).await
    }

    async fn mark_consumed(&self, token_hash: &str, at: SystemTime) -> Result<bool, IdentityError> {
        let record = self.inner.get(token_hash).await?;
        if let Some(record) = record {
            if record.purpose == TokenPurpose::EMAIL_VERIFICATION {
                self.faults.check("consumeVerification")?;
            } else if record.purpose == TokenPurpose::PASSWORD_RESET {
                self.faults.check("consumeReset")?;
            }
        }
        self.inner.mark_consumed(token_hash, at).await
    }

    async fn delete_by_subject(&self, purpose: &str, subject: &str) -> Result<(), IdentityError> {
        if purpose == TokenPurpose::SIGN_IN {
            self.faults.check("voidSignInLinks")?;
        }
        self.inner.delete_by_subject(purpose, subject).await
    }

    async fn replace_pending(&self, record: TokenFlowRecord) -> Result<(), IdentityError> {
        self.inner.replace_pending(record).await
    }
}

/// Makes the store's email lookup fold with `fold` before matching.
pub(super) fn fold_lookups(store: &Arc<Store>, fold: fn(&str) -> String) {
    let weak = Arc::downgrade(store);
    store.hooks().find_by_email = hook(move |address: String| {
        let weak = weak.clone();
        async move {
            let store = weak.upgrade()?;
            let state = store.state();
            let found = state
                .email_to_id
                .get(&fold(&address))
                .and_then(|id| state.by_id.get(id))
                .cloned();
            Some(Ok(found))
        }
    });
}

pub(super) fn account_lockout(max_attempts: u32) -> Arc<DefaultAccountLockout> {
    Arc::new(
        DefaultAccountLockout::new(Arc::new(MemoryLockoutStore::new()))
            .with_max_attempts(NonZeroU32::new(max_attempts).unwrap())
            .with_lock_duration(Duration::from_secs(60)),
    )
}

/// `makeService`: reset and verification hooks, sessions recording each
/// revocation, a base URL.
pub(super) struct Made {
    pub(super) service: IdentityService<Store>,
    pub(super) store: Arc<Store>,
    pub(super) resets: Outbox,
    pub(super) verifications: Outbox,
    pub(super) revoked: Arc<Mutex<Vec<String>>>,
}

pub(super) struct RecordingSessions(pub(super) Arc<Mutex<Vec<String>>>);

#[async_trait]
impl RevocableSessionService for RecordingSessions {
    async fn revoke_all_by_user(&self, user_id: &str) -> Result<u64, IdentityError> {
        self.0.lock().unwrap().push(user_id.to_owned());
        Ok(1)
    }

    async fn revoke_others(&self, _user_id: &str, _keep: &str) -> Result<u64, IdentityError> {
        Ok(0)
    }
}

pub(super) fn make_service() -> Made {
    make_service_with(tokens())
}

pub(super) fn make_service_with(tokens: TokenFlowService) -> Made {
    let store = Store::new();
    let resets = Outbox::default();
    let verifications = Outbox::default();
    let revoked = Arc::new(Mutex::new(Vec::new()));
    let mut delivery = hooks();
    delivery.send_password_reset = Some(resets.hook());
    delivery.send_email_verification = Some(verifications.hook());
    let service = builder(&store)
        .tokens(tokens)
        .sessions(Arc::new(RecordingSessions(revoked.clone())))
        .delivery(delivery)
        .base_url("https://app.example")
        .build()
        .unwrap();
    Made {
        service,
        store,
        resets,
        verifications,
        revoked,
    }
}

pub(super) fn sign_up(
    service: &IdentityService<Store>,
    password: &str,
    profile: Profile,
) -> TestUser {
    run(service.sign_up(password, profile)).unwrap()
}

pub(super) fn sign_in(
    service: &IdentityService<Store>,
    identifier: &str,
    password: &str,
) -> Option<String> {
    run(service.sign_in(identifier, password))
        .unwrap()
        .map(|user| user.id)
}

pub(super) fn code(result: Result<impl std::fmt::Debug, IdentityError>) -> IdentityErrorCode {
    result.expect_err("expected an error").code()
}

#[allow(dead_code)]
fn assert_send_futures(service: &IdentityService<Store>) {
    fn send<T: Send>(_: T) {}
    send(service.sign_up("", Profile::default()));
    send(service.sign_in("", ""));
    send(service.reset_password("", ""));
    send(service.request_password_reset(""));
    send(service.verify_email("", None));
    send(service.request_sign_in_code(""));
    send(service.verify_sign_in_code("", ""));
    send(service.consume_sign_in_link("", ConsumeSignInLinkOptions::new()));
}
