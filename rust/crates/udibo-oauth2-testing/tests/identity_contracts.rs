//! The identity contract suites against the in-memory stores.
#![cfg(feature = "identity")]

use std::sync::Arc;

use udibo_oauth2::services::async_trait;
use udibo_oauth2_identity::error::IdentityError;
use udibo_oauth2_identity::lockout::{LockoutStore, MemoryLockoutStore};
use udibo_oauth2_identity::mfa::{MemoryMfaStore, MfaStore};
use udibo_oauth2_identity::otp::{MemoryOtpStore, OtpRecord, OtpStore};
use udibo_oauth2_identity::passkeys::{
    MemoryPasskeyChallengeStore, MemoryPasskeyStore, PasskeyChallengeStore, PasskeyStore,
};
use udibo_oauth2_identity::rate_limit::{MemoryRateLimitStore, RateLimitStore};
use udibo_oauth2_identity::token_flow::{MemoryTokenFlowStore, TokenFlowStore};
use udibo_oauth2_testing::contract::{
    Fixture, LockoutStoreFixture, MfaStoreFixture, OtpStoreFixture, PasskeyChallengeStoreFixture,
    PasskeyStoreFixture, RateLimitStoreFixture, TokenFlowStoreFixture,
    run_lockout_store_contract_tests, run_mfa_store_contract_tests, run_otp_store_contract_tests,
    run_passkey_challenge_store_contract_tests, run_passkey_store_contract_tests,
    run_rate_limit_store_contract_tests, run_token_flow_store_contract_tests,
};

struct Memory {
    token_flow: MemoryTokenFlowStore,
    otp: Arc<MemoryOtpStore>,
    rate_limit: MemoryRateLimitStore,
    lockout: MemoryLockoutStore,
    mfa: MemoryMfaStore,
    passkeys: MemoryPasskeyStore,
    challenges: MemoryPasskeyChallengeStore,
}

#[async_trait]
impl Fixture for Memory {
    async fn new() -> Self {
        Self {
            token_flow: MemoryTokenFlowStore::new(),
            otp: Arc::new(MemoryOtpStore::new()),
            rate_limit: MemoryRateLimitStore::new(),
            lockout: MemoryLockoutStore::new(),
            mfa: MemoryMfaStore::new(),
            passkeys: MemoryPasskeyStore::new(),
            challenges: MemoryPasskeyChallengeStore::new(),
        }
    }
}

impl TokenFlowStoreFixture for Memory {
    fn token_flow_store(&self) -> &dyn TokenFlowStore {
        &self.token_flow
    }
}

impl OtpStoreFixture for Memory {
    fn otp_store(&self) -> Arc<dyn OtpStore> {
        self.otp.clone()
    }
}

impl RateLimitStoreFixture for Memory {
    fn rate_limit_store(&self) -> &dyn RateLimitStore {
        &self.rate_limit
    }
}

impl LockoutStoreFixture for Memory {
    fn lockout_store(&self) -> &dyn LockoutStore {
        &self.lockout
    }
}

impl MfaStoreFixture for Memory {
    fn mfa_store(&self) -> &dyn MfaStore {
        &self.mfa
    }
}

impl PasskeyStoreFixture for Memory {
    fn passkey_store(&self) -> &dyn PasskeyStore {
        &self.passkeys
    }
}

impl PasskeyChallengeStoreFixture for Memory {
    fn passkey_challenge_store(&self) -> &dyn PasskeyChallengeStore {
        &self.challenges
    }
}

run_token_flow_store_contract_tests!(Memory);
run_passkey_store_contract_tests!(Memory);
run_passkey_challenge_store_contract_tests!(Memory);
run_mfa_store_contract_tests!(Memory);
run_lockout_store_contract_tests!(Memory);
run_otp_store_contract_tests!(Memory);
run_rate_limit_store_contract_tests!(Memory);

mod attribute_form {
    use super::*;

    run_token_flow_store_contract_tests!(Memory, allow(dead_code));
    run_otp_store_contract_tests!(Memory, allow(dead_code));
    run_rate_limit_store_contract_tests!(Memory, allow(dead_code));
    run_lockout_store_contract_tests!(Memory, allow(dead_code));
    run_mfa_store_contract_tests!(Memory, allow(dead_code));
    run_passkey_store_contract_tests!(Memory, allow(dead_code));
    run_passkey_challenge_store_contract_tests!(Memory, allow(dead_code));
}

/// A store keeping one code per `(email, purpose)`: `create` replaces the
/// pair's code, as an upsert on a unique index would.
struct OneCodeStore(MemoryOtpStore);

#[async_trait]
impl OtpStore for OneCodeStore {
    async fn create(&self, record: OtpRecord) -> Result<(), IdentityError> {
        self.0.invalidate(&record.email, &record.purpose).await?;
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

    async fn invalidate(&self, email: &str, purpose: &str) -> Result<(), IdentityError> {
        self.0.invalidate(email, purpose).await
    }
}

mod one_active_code {
    use super::*;

    struct OneCode(Arc<OneCodeStore>);

    #[async_trait]
    impl Fixture for OneCode {
        async fn new() -> Self {
            Self(Arc::new(OneCodeStore(MemoryOtpStore::new())))
        }
    }

    impl OtpStoreFixture for OneCode {
        fn otp_store(&self) -> Arc<dyn OtpStore> {
            self.0.clone()
        }

        fn one_active_code(&self) -> bool {
            true
        }
    }

    run_otp_store_contract_tests!(OneCode);
}
