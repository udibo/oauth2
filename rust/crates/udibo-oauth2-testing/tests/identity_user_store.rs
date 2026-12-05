//! The `identity-user-store` suite against an in-memory application store,
//! and proof that its cases reject stores with each known fault.
#![cfg(feature = "identity")]

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Mutex;

use futures_executor::block_on;
use udibo_oauth2::models::User;
use udibo_oauth2::services::async_trait;
use udibo_oauth2_identity::error::IdentityError;
use udibo_oauth2_identity::password::PasswordCredential;
use udibo_oauth2_identity::service::{IdentityUserStore, ReplaceCredentialBinding};
use udibo_oauth2_testing::contract::identity_user_store as cases;
use udibo_oauth2_testing::contract::{
    Fixture, IdentityUserContractProfile, IdentityUserStoreFixture, ResetStep,
    run_identity_user_store_contract_tests,
};

#[derive(Clone, Debug)]
struct AppUser {
    id: String,
}

impl User for AppUser {
    fn id(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.id)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    CasStale,
    CasParams,
    CasRace,
    CasLegacy,
    EmailGuard,
    LegacyClear,
    ResetSessions,
    ResetNotAtomic,
    ResetSessionsEarly,
    ResetLegacyEarly,
}

fn uuid(sequence: u32) -> String {
    format!("019b0000-0000-7000-8000-{sequence:012}")
}

#[derive(Clone, Default)]
struct State {
    emails: HashMap<String, String>,
    credentials: HashMap<String, PasswordCredential>,
    verified: HashSet<String>,
    stale: HashMap<String, PasswordCredential>,
    legacy: HashMap<String, String>,
    sessions: HashMap<String, (String, bool)>,
    fail_reset: Option<ResetStep>,
    sequence: u32,
    session_sequence: u32,
}

impl State {
    fn revoke_sessions(&mut self, user_id: &str, fault: Option<Fault>) -> u64 {
        let mut revoked = 0;
        for (owner, live) in self.sessions.values_mut() {
            if owner != user_id || !*live {
                continue;
            }
            if fault != Some(Fault::ResetSessions) {
                *live = false;
            }
            revoked += 1;
        }
        revoked
    }

    fn take_fault(&mut self, step: ResetStep) -> Result<(), IdentityError> {
        if self.fail_reset != Some(step) {
            return Ok(());
        }
        self.fail_reset = None;
        Err(IdentityError::unexpected(format!(
            "injected {step:?} failure"
        )))
    }
}

struct Store {
    state: Mutex<State>,
    fault: Option<Fault>,
}

impl Store {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

async fn yield_once() {
    let mut yielded = false;
    std::future::poll_fn(|context| {
        if yielded {
            std::task::Poll::Ready(())
        } else {
            yielded = true;
            context.waker().wake_by_ref();
            std::task::Poll::Pending
        }
    })
    .await;
}

#[async_trait]
impl IdentityUserStore for Store {
    type User = AppUser;
    type Profile = String;

    async fn create(
        &self,
        email: String,
        credential: PasswordCredential,
    ) -> Result<AppUser, IdentityError> {
        let mut state = self.state();
        state.sequence += 1;
        let id = uuid(state.sequence);
        state.emails.insert(id.clone(), email);
        state.credentials.insert(id.clone(), credential);
        Ok(AppUser { id })
    }

    async fn find_by_identifier(&self, identifier: &str) -> Result<Option<AppUser>, IdentityError> {
        self.find_by_email(identifier).await
    }

    async fn find_by_email(&self, email: &str) -> Result<Option<AppUser>, IdentityError> {
        Ok(self
            .state()
            .emails
            .iter()
            .find(|(_, stored)| *stored == email)
            .map(|(id, _)| AppUser { id: id.clone() }))
    }

    async fn email_of(&self, user: &AppUser) -> Result<Option<String>, IdentityError> {
        Ok(self.state().emails.get(&user.id).cloned())
    }

    async fn get_credential(
        &self,
        user_id: &str,
    ) -> Result<Option<PasswordCredential>, IdentityError> {
        let state = self.state();
        Ok(state
            .stale
            .get(user_id)
            .or_else(|| state.credentials.get(user_id))
            .cloned())
    }

    async fn set_credential(
        &self,
        user_id: &str,
        credential: PasswordCredential,
    ) -> Result<(), IdentityError> {
        self.state()
            .credentials
            .insert(user_id.to_owned(), credential);
        Ok(())
    }

    async fn reset_credential(
        &self,
        user_id: &str,
        credential: PasswordCredential,
    ) -> Result<u64, IdentityError> {
        let fault = self.fault;
        let mut state = self.state();
        match fault {
            Some(Fault::ResetNotAtomic) => {
                state.credentials.insert(user_id.to_owned(), credential);
                state.take_fault(ResetStep::Credential)?;
                state.legacy.remove(user_id);
                state.take_fault(ResetStep::Legacy)?;
                let revoked = state.revoke_sessions(user_id, fault);
                state.take_fault(ResetStep::Sessions)?;
                Ok(revoked)
            }
            Some(Fault::ResetSessionsEarly) => {
                let revoked = state.revoke_sessions(user_id, fault);
                state.take_fault(ResetStep::Sessions)?;
                state.take_fault(ResetStep::Credential)?;
                state.take_fault(ResetStep::Legacy)?;
                state.credentials.insert(user_id.to_owned(), credential);
                state.legacy.remove(user_id);
                Ok(revoked)
            }
            Some(Fault::ResetLegacyEarly) => {
                state.legacy.remove(user_id);
                state.take_fault(ResetStep::Legacy)?;
                state.take_fault(ResetStep::Credential)?;
                state.take_fault(ResetStep::Sessions)?;
                state.credentials.insert(user_id.to_owned(), credential);
                Ok(state.revoke_sessions(user_id, fault))
            }
            _ => {
                let mut staged = state.clone();
                staged.credentials.insert(user_id.to_owned(), credential);
                staged.legacy.remove(user_id);
                let revoked = staged.revoke_sessions(user_id, fault);
                state.take_fault(ResetStep::Credential)?;
                state.take_fault(ResetStep::Legacy)?;
                state.take_fault(ResetStep::Sessions)?;
                staged.fail_reset = None;
                *state = staged;
                Ok(revoked)
            }
        }
    }

    async fn replace_credential(
        &self,
        user_id: &str,
        expected: Option<&PasswordCredential>,
        credential: PasswordCredential,
        binding: ReplaceCredentialBinding,
    ) -> Result<bool, IdentityError> {
        {
            let mut state = self.state();
            if self.fault != Some(Fault::CasLegacy)
                && let Some(bound) = &binding.legacy_credential
                && state.legacy.get(user_id) != Some(bound)
            {
                return Ok(false);
            }
            let current = state.credentials.get(user_id);
            let same = match (expected, current) {
                (None, None) => true,
                (Some(expected), Some(current)) => {
                    current.hash == expected.hash
                        && current.salt == expected.salt
                        && (self.fault == Some(Fault::CasParams)
                            || current.params == expected.params)
                }
                _ => false,
            };
            if !same {
                if self.fault == Some(Fault::CasStale)
                    && let Some(expected) = expected
                    && expected.hash == "11".repeat(32)
                    && current.is_some_and(|current| current.hash == "33".repeat(32))
                {
                    state.stale.insert(user_id.to_owned(), expected.clone());
                }
                return Ok(false);
            }
            if self.fault != Some(Fault::CasRace) {
                state.credentials.insert(user_id.to_owned(), credential);
                return Ok(true);
            }
        }
        yield_once().await;
        self.state()
            .credentials
            .insert(user_id.to_owned(), credential);
        Ok(true)
    }

    async fn mark_email_verified(
        &self,
        user_id: &str,
        email: Option<&str>,
    ) -> Result<(), IdentityError> {
        let mut state = self.state();
        let matches = state.emails.get(user_id).is_some_and(|stored| {
            self.fault == Some(Fault::EmailGuard) || email.is_none_or(|email| stored == email)
        });
        if matches {
            state.verified.insert(user_id.to_owned());
        }
        Ok(())
    }

    async fn get_legacy_credential(&self, user_id: &str) -> Result<Option<String>, IdentityError> {
        Ok(self.state().legacy.get(user_id).cloned())
    }

    async fn clear_legacy_credential(&self, user_id: &str) -> Result<(), IdentityError> {
        if self.fault != Some(Fault::LegacyClear) {
            self.state().legacy.remove(user_id);
        }
        Ok(())
    }
}

trait FaultSlot: Send + Sync + 'static {
    const FAULT: Option<Fault>;
}

struct Users<S: FaultSlot> {
    store: Store,
    _slot: std::marker::PhantomData<S>,
}

#[async_trait]
impl<S: FaultSlot> Fixture for Users<S> {
    async fn new() -> Self {
        Self {
            store: Store {
                state: Mutex::new(State::default()),
                fault: S::FAULT,
            },
            _slot: std::marker::PhantomData,
        }
    }
}

#[async_trait]
impl<S: FaultSlot> IdentityUserStoreFixture for Users<S> {
    type Store = Store;

    fn identity_user_store(&self) -> &Store {
        &self.store
    }

    fn unknown_user_id(&self) -> String {
        uuid(999)
    }

    fn profile(&self, sequence: u8) -> IdentityUserContractProfile<String> {
        let email = format!("user{sequence}@example.invalid");
        IdentityUserContractProfile::new(email.clone(), email.clone(), email)
    }

    fn legacy_credentials(&self) -> bool {
        true
    }

    async fn remove_credential(&self, user_id: &str) {
        self.store.state().credentials.remove(user_id);
    }

    async fn set_email(&self, user_id: &str, email: &str) {
        let mut state = self.store.state();
        state.emails.insert(user_id.to_owned(), email.to_owned());
        state.verified.remove(user_id);
    }

    async fn is_email_verified(&self, user_id: &str) -> bool {
        self.store.state().verified.contains(user_id)
    }

    async fn set_legacy_credential(&self, user_id: &str, hash: &str) {
        self.store
            .state()
            .legacy
            .insert(user_id.to_owned(), hash.to_owned());
    }

    async fn start_session(&self, user_id: &str) -> String {
        let mut state = self.store.state();
        state.session_sequence += 1;
        let id = uuid(state.session_sequence + 500);
        state
            .sessions
            .insert(id.clone(), (user_id.to_owned(), true));
        id
    }

    async fn is_session_live(&self, session_id: &str) -> bool {
        self.store
            .state()
            .sessions
            .get(session_id)
            .is_some_and(|(_, live)| *live)
    }

    async fn fail_next_reset(&self, step: ResetStep) {
        self.store.state().fail_reset = Some(step);
    }
}

struct Sound;
impl FaultSlot for Sound {
    const FAULT: Option<Fault> = None;
}

type Memory = Users<Sound>;

run_identity_user_store_contract_tests!(Memory);

/// The same store with no imported passwords: the legacy cases return early.
struct NoLegacy(Memory);

#[async_trait]
impl Fixture for NoLegacy {
    async fn new() -> Self {
        Self(Memory::new().await)
    }
}

#[async_trait]
impl IdentityUserStoreFixture for NoLegacy {
    type Store = Store;

    fn identity_user_store(&self) -> &Store {
        self.0.identity_user_store()
    }

    fn unknown_user_id(&self) -> String {
        self.0.unknown_user_id()
    }

    fn profile(&self, sequence: u8) -> IdentityUserContractProfile<String> {
        self.0.profile(sequence)
    }

    async fn remove_credential(&self, user_id: &str) {
        self.0.remove_credential(user_id).await;
    }

    async fn set_email(&self, user_id: &str, email: &str) {
        self.0.set_email(user_id, email).await;
    }

    async fn is_email_verified(&self, user_id: &str) -> bool {
        self.0.is_email_verified(user_id).await
    }

    async fn start_session(&self, user_id: &str) -> String {
        self.0.start_session(user_id).await
    }

    async fn is_session_live(&self, session_id: &str) -> bool {
        self.0.is_session_live(session_id).await
    }

    async fn fail_next_reset(&self, step: ResetStep) {
        self.0.fail_next_reset(step).await;
    }
}

mod without_legacy {
    use super::*;

    run_identity_user_store_contract_tests!(NoLegacy);
}

fn fails(case: impl Future<Output = ()>) -> bool {
    catch_unwind(AssertUnwindSafe(|| block_on(case))).is_err()
}

async fn suite_fails<S: FaultSlot>() -> bool {
    macro_rules! each {
        ($($case:ident),* $(,)?) => {
            false $(|| fails(async { cases::$case(&Users::<S>::new().await).await }))*
        };
    }
    each!(
        returns_none_for_unknown_lookup_keys,
        creates_distinct_users_and_resolves_each,
        replaces_every_credential_field_without_changing_another_user,
        compares_every_credential_value,
        upgrades_absent_credential_only_once,
        allows_exactly_one_concurrent_replacement,
        resets_credential_and_revokes_every_session,
        changes_nothing_when_reset_fails_at_any_step,
        verifies_only_issued_email_and_is_idempotent,
        upgrades_imported_credential_only_while_its_hash_stands,
        clears_selected_imported_credential_idempotently,
    )
}

macro_rules! faulty {
    ($($name:ident => $fault:ident),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                struct Slot;
                impl FaultSlot for Slot {
                    const FAULT: Option<Fault> = Some(Fault::$fault);
                }
                assert!(
                    block_on(suite_fails::<Slot>()),
                    "faulty store unexpectedly passed: {:?}",
                    Fault::$fault
                );
            }
        )*
    };
}

faulty!(
    rejects_a_stale_read_after_a_lost_replace => CasStale,
    rejects_a_replace_ignoring_params => CasParams,
    rejects_a_read_then_write_replace => CasRace,
    rejects_an_upgrade_outliving_its_imported_hash => CasLegacy,
    rejects_verifying_a_changed_email => EmailGuard,
    rejects_a_clear_that_keeps_the_imported_hash => LegacyClear,
    rejects_a_reset_that_leaves_sessions_live => ResetSessions,
    rejects_a_reset_that_is_not_atomic => ResetNotAtomic,
    rejects_a_reset_revoking_sessions_before_failing => ResetSessionsEarly,
    rejects_a_reset_dropping_the_imported_hash_before_failing => ResetLegacyEarly,
);
