//! The exchange and rotation suites hold a store between its claim and its
//! insert: a store shaped like a database-backed one passes, and the
//! shapes that leave a gap there fail the held cases.

#![allow(clippy::unwrap_used, reason = "test store")]

mod common;

use std::collections::HashSet;
use std::marker::PhantomData;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex};
use std::task::{Poll, Waker};
use std::time::Duration;

use common::{App, Forgetful, Memory, Racy, TokenShape};
use udibo_oauth2::authorization::IssuedToken;
use udibo_oauth2::authorization::grants::save_issued_token;
use udibo_oauth2::error::{OAuth2Error, ServiceError};
use udibo_oauth2::models::{AuthorizationCode, DeviceAuthorization, RefreshToken, Token};
use udibo_oauth2::services::{
    AuthorizationCodeService, AuthorizationCodeTokenStore, CodeExchange, DeviceAuthorizationKey,
    DeviceAuthorizationService, DeviceCodeTokenStore, RefreshTokenStore, TokenReader, TokenStore,
    TokenTypeHint, async_trait,
};
use udibo_oauth2_testing::contract::{
    ClaimBarrier, ContractTokenStore, Fixture, block_on, code_exchange, device_code_exchange,
    run_code_exchange_contract_tests, run_device_code_exchange_contract_tests,
    run_token_rotation_contract_tests, token_rotation,
};
use udibo_oauth2_testing::{
    MemoryAuthorizationCodeService, MemoryDeviceAuthorizationService, MemoryTokenStore,
};

#[derive(Default)]
struct KeyedLocks {
    held: Mutex<HashSet<String>>,
    waiting: Mutex<Vec<Waker>>,
}

struct KeyGuard<'a> {
    locks: &'a KeyedLocks,
    key: String,
}

impl Drop for KeyGuard<'_> {
    fn drop(&mut self) {
        self.locks.held.lock().unwrap().remove(&self.key);
        for waker in std::mem::take(&mut *self.locks.waiting.lock().unwrap()) {
            waker.wake();
        }
    }
}

impl KeyedLocks {
    async fn lock(&self, key: &str) -> KeyGuard<'_> {
        std::future::poll_fn(|cx| {
            let mut waiting = self.waiting.lock().unwrap();
            if self.held.lock().unwrap().insert(key.to_owned()) {
                Poll::Ready(())
            } else {
                waiting.push(cx.waker().clone());
                Poll::Pending
            }
        })
        .await;
        KeyGuard {
            locks: self,
            key: key.to_owned(),
        }
    }
}

/// What the store gets wrong, if anything.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fault {
    /// None: each step locks its key, claims at commit, and awaits the
    /// barrier in between.
    Sound,
    /// Never awaits the barrier, though the fixture says it does.
    Unwired,
    /// Takes no lock, so its claim is invisible until it commits.
    Unlocked,
    /// Claims first, as a plain revocation with no `rotated_at`, and keeps
    /// the claim when the insert fails.
    Burns,
    /// Claims first, and its `revoke_code` takes no lock, so a replay misses
    /// the token still being inserted.
    Blind,
}

struct Held {
    inner: Arc<MemoryTokenStore<App>>,
    codes: Arc<MemoryAuthorizationCodeService<App>>,
    devices: Arc<MemoryDeviceAuthorizationService<App>>,
    barrier: ClaimBarrier,
    locks: KeyedLocks,
    fault: Fault,
}

impl Held {
    async fn lock(&self, key: &str) -> Option<KeyGuard<'_>> {
        if self.fault == Fault::Unlocked {
            None
        } else {
            Some(self.locks.lock(key).await)
        }
    }

    async fn after_claim(&self) -> Result<(), OAuth2Error> {
        if self.fault == Fault::Unwired {
            Ok(())
        } else {
            self.barrier.after_claim().await
        }
    }
}

#[async_trait]
impl TokenReader<App> for Held {
    async fn get_token(&self, access_token: &str) -> Result<Option<Token<App>>, ServiceError> {
        self.inner.get_token(access_token).await
    }
}

#[async_trait]
impl TokenStore<App> for Held {
    async fn get_refresh_token(
        &self,
        refresh_token: &str,
    ) -> Result<Option<RefreshToken<App>>, ServiceError> {
        self.inner.get_refresh_token(refresh_token).await
    }

    async fn save(&self, token: Token<App>) -> Result<Token<App>, ServiceError> {
        self.inner.save(token).await
    }

    async fn save_refresh_token(
        &self,
        token: RefreshToken<App>,
    ) -> Result<RefreshToken<App>, ServiceError> {
        self.inner.save_refresh_token(token).await
    }

    async fn revoke(&self, value: &str, token_type: TokenTypeHint) -> Result<bool, ServiceError> {
        self.inner.revoke(value, token_type).await
    }

    async fn get_revoked_refresh_token(
        &self,
        refresh_token: &str,
    ) -> Result<Option<RefreshToken<App>>, ServiceError> {
        self.inner.get_revoked_refresh_token(refresh_token).await
    }

    async fn revoke_family(&self, family_id: &str) -> Result<bool, ServiceError> {
        let _guard = self.lock(family_id).await;
        self.inner.revoke_family(family_id).await
    }

    async fn revoke_by_user(&self, user_id: &str) -> Result<bool, ServiceError> {
        self.inner.revoke_by_user(user_id).await
    }
}

#[async_trait]
impl AuthorizationCodeTokenStore<App> for Held {
    async fn exchange_code(
        &self,
        code: &str,
        authorization_code: &AuthorizationCode<App>,
        token: IssuedToken<App>,
    ) -> Result<CodeExchange<App>, ServiceError> {
        let _guard = self.lock(code).await;
        if matches!(self.fault, Fault::Burns | Fault::Blind) {
            if !self.codes.revoke(code).await? {
                return Ok(CodeExchange::Claimed);
            }
            self.after_claim().await?;
            let mut token = token;
            token.token_mut().code = Some(code.to_owned().into());
            return save_issued_token(&*self.inner, token)
                .await
                .map(CodeExchange::Exchanged);
        }
        if self.codes.get(code).await?.is_none() {
            return Ok(CodeExchange::Claimed);
        }
        self.after_claim().await?;
        self.inner
            .exchange_code(code, authorization_code, token)
            .await
    }

    async fn revoke_code(
        &self,
        code: &str,
        client: Option<&common::TestClient>,
        code_verifier_hash: Option<&str>,
    ) -> Result<bool, ServiceError> {
        let _guard = if self.fault == Fault::Blind {
            None
        } else {
            self.lock(code).await
        };
        self.inner
            .revoke_code(code, client, code_verifier_hash)
            .await
    }
}

#[async_trait]
impl DeviceCodeTokenStore<App> for Held {
    async fn exchange_device_code(
        &self,
        device_code: &str,
        authorization: &DeviceAuthorization<App>,
        token: IssuedToken<App>,
    ) -> Result<CodeExchange<App>, ServiceError> {
        let _guard = self.lock(device_code).await;
        if self.fault == Fault::Burns {
            if !self
                .devices
                .revoke(DeviceAuthorizationKey::DeviceCode(device_code))
                .await?
            {
                return Ok(CodeExchange::Claimed);
            }
            self.after_claim().await?;
            return save_issued_token(&*self.inner, token)
                .await
                .map(CodeExchange::Exchanged);
        }
        if self
            .devices
            .get_by_device_code(device_code)
            .await?
            .is_none()
        {
            return Ok(CodeExchange::Claimed);
        }
        self.after_claim().await?;
        self.inner
            .exchange_device_code(device_code, authorization, token)
            .await
    }
}

#[async_trait]
impl RefreshTokenStore<App> for Held {
    async fn rotate(
        &self,
        current: &RefreshToken<App>,
        next: RefreshToken<App>,
    ) -> Result<Option<RefreshToken<App>>, ServiceError> {
        let _guard = self
            .lock(current.family_id.as_deref().unwrap_or_default())
            .await;
        let refresh = current.refresh_token.expose_secret();
        if self.fault == Fault::Burns {
            if !self
                .inner
                .revoke(refresh, TokenTypeHint::RefreshToken)
                .await?
            {
                return Ok(None);
            }
            self.after_claim().await?;
            return self.inner.save_refresh_token(next).await.map(Some);
        }
        if self.inner.get_refresh_token(refresh).await?.is_none() {
            return Ok(None);
        }
        self.after_claim().await?;
        self.inner.rotate(current, next).await
    }

    async fn has_live_refresh_token(&self, family_id: &str) -> Result<bool, ServiceError> {
        self.inner.has_live_refresh_token(family_id).await
    }

    async fn is_within_replay_grace(
        &self,
        tombstone: &RefreshToken<App>,
        grace: Duration,
    ) -> Result<bool, ServiceError> {
        self.inner.is_within_replay_grace(tombstone, grace).await
    }
}

trait FaultKind: Send + Sync + 'static {
    const FAULT: Fault;
}

struct Shaped<K>(PhantomData<K>);

impl<K: FaultKind> TokenShape for Shaped<K> {
    fn build(
        tokens: Arc<MemoryTokenStore<App>>,
        codes: Arc<MemoryAuthorizationCodeService<App>>,
        devices: Arc<MemoryDeviceAuthorizationService<App>>,
    ) -> (Arc<dyn ContractTokenStore<App>>, Option<ClaimBarrier>) {
        let barrier = ClaimBarrier::new();
        let held = Held {
            inner: tokens,
            codes,
            devices,
            barrier: barrier.clone(),
            locks: KeyedLocks::default(),
            fault: K::FAULT,
        };
        (Arc::new(held), Some(barrier))
    }
}

macro_rules! fault {
    ($name:ident, $fault:expr) => {
        struct $name;
        impl FaultKind for $name {
            const FAULT: Fault = $fault;
        }
    };
}

fault!(SoundKind, Fault::Sound);
fault!(UnwiredKind, Fault::Unwired);
fault!(UnlockedKind, Fault::Unlocked);
fault!(BurnsKind, Fault::Burns);
fault!(BlindKind, Fault::Blind);

type Sound = Memory<Shaped<SoundKind>>;
type Unwired = Memory<Shaped<UnwiredKind>>;
type Unlocked = Memory<Shaped<UnlockedKind>>;
type Burns = Memory<Shaped<BurnsKind>>;
type Blind = Memory<Shaped<BlindKind>>;

run_code_exchange_contract_tests!(Sound);
run_device_code_exchange_contract_tests!(Sound);
run_token_rotation_contract_tests!(Sound);

fn failure<F: Fixture, Fut: std::future::Future<Output = ()>>(
    case: impl FnOnce(F) -> Fut,
) -> Option<String> {
    catch_unwind(AssertUnwindSafe(|| {
        block_on(async { case(F::new().await).await })
    }))
    .err()
    .map(|panic| {
        panic
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| panic.downcast_ref::<&str>().map(|text| (*text).to_owned()))
            .unwrap_or_default()
    })
}

macro_rules! fails {
    ($fixture:ty, $suite:ident :: $case:ident) => {
        failure::<$fixture, _>(|fixture| async move { $suite::$case(&fixture).await })
    };
}

#[test]
fn held_cases_fail_a_store_that_never_awaits_the_barrier() {
    let failures = [
        fails!(Unwired, code_exchange::refuses_second_exchange_starts_first),
        fails!(Unwired, code_exchange::does_not_hold_exchange_another),
        fails!(Unwired, code_exchange::rolls_claim_back_insert_fails),
        fails!(Unwired, code_exchange::leaves_no_live_token_code),
        fails!(
            Unwired,
            device_code_exchange::refuses_second_exchange_starts_first
        ),
        fails!(Unwired, device_code_exchange::rolls_claim_back_insert_fails),
        fails!(
            Unwired,
            token_rotation::refuses_second_rotation_starts_first
        ),
        fails!(Unwired, token_rotation::leaves_no_live_member_family),
        fails!(Unwired, token_rotation::does_not_hold_rotation_another),
        fails!(Unwired, token_rotation::rolls_claim_back_insert_fails),
    ];
    for failure in failures {
        assert!(
            failure.as_deref().is_some_and(
                |message| message.contains("without awaiting ClaimBarrier::after_claim")
            ),
            "{failure:?}"
        );
    }
}

#[test]
fn second_claim_cases_fail_a_store_whose_claim_is_invisible_until_commit() {
    assert!(
        fails!(
            Unlocked,
            code_exchange::refuses_second_exchange_starts_first
        )
        .is_some()
    );
    assert!(
        fails!(
            Unlocked,
            device_code_exchange::refuses_second_exchange_starts_first
        )
        .is_some()
    );
    assert!(
        fails!(
            Unlocked,
            token_rotation::refuses_second_rotation_starts_first
        )
        .is_some()
    );
}

#[test]
fn failed_insert_cases_fail_a_store_that_keeps_its_claim() {
    for failure in [
        fails!(Burns, code_exchange::leaves_code_claimable_persists_nothing),
        fails!(Burns, code_exchange::rolls_claim_back_insert_fails),
        fails!(
            Burns,
            device_code_exchange::leaves_authorization_claimable_persists_nothing
        ),
        fails!(Burns, device_code_exchange::rolls_claim_back_insert_fails),
        fails!(Burns, token_rotation::leaves_parent_live_persists_nothing),
        fails!(Burns, token_rotation::rolls_claim_back_insert_fails),
    ] {
        assert!(failure.is_some());
    }
}

#[test]
fn revoke_case_fails_a_store_whose_claim_leaves_no_rotated_out_tombstone() {
    let failure = fails!(Burns, token_rotation::leaves_no_live_member_revoke);
    assert!(
        failure
            .as_deref()
            .is_some_and(|message| message.contains("visible to get_revoked_refresh_token")),
        "{failure:?}"
    );
}

#[test]
fn replay_case_fails_a_store_whose_revoke_code_misses_an_exchange_in_flight() {
    let failure = fails!(Blind, code_exchange::leaves_no_live_token_code);
    assert!(
        failure
            .as_deref()
            .is_some_and(|message| message.contains("must still leave no live token")),
        "{failure:?}"
    );
}

#[test]
fn independent_handle_cases_fail_a_store_that_keeps_writes_in_each_handle() {
    type Forgets = Memory<Forgetful>;
    let failures = [
        fails!(Forgets, code_exchange::exchanges_code_after_writer_closes),
        fails!(
            Forgets,
            code_exchange::hands_code_to_exactly_one_of_n_independent_handles
        ),
        fails!(
            Forgets,
            device_code_exchange::exchanges_authorization_after_writer_closes
        ),
        fails!(
            Forgets,
            device_code_exchange::hands_authorization_to_exactly_one_of_n_independent_handles
        ),
        fails!(Forgets, token_rotation::rotates_token_after_writer_closes),
        fails!(
            Forgets,
            token_rotation::one_successor_across_n_independent_handles
        ),
    ];
    for failure in failures {
        assert!(
            failure.is_some(),
            "a case passed a store that forgets across handles"
        );
    }
}

#[test]
fn independent_handle_race_cases_fail_a_store_that_reads_yields_then_writes() {
    type Races = Memory<Racy>;
    let failures = [
        fails!(
            Races,
            code_exchange::hands_code_to_exactly_one_of_n_independent_handles
        ),
        fails!(
            Races,
            device_code_exchange::hands_authorization_to_exactly_one_of_n_independent_handles
        ),
        fails!(
            Races,
            token_rotation::one_successor_across_n_independent_handles
        ),
    ];
    for failure in failures {
        assert!(
            failure
                .as_deref()
                .is_some_and(|message| message.contains("workers with their own connections")),
            "{failure:?}"
        );
    }
}
