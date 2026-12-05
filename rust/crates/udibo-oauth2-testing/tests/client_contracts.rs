//! The client storage contract suites against the in-memory stores.
#![cfg(feature = "client")]

use udibo_oauth2::client::{AuthRequestStorage, MemoryAuthRequestStorage};
use udibo_oauth2::services::async_trait;
use udibo_oauth2_testing::contract::{
    AuthRequestStorageFixture, ClearScope, Fixture, run_auth_request_storage_contract_tests,
};

struct Memory(MemoryAuthRequestStorage);

#[async_trait]
impl Fixture for Memory {
    async fn new() -> Self {
        Self(MemoryAuthRequestStorage::new())
    }
}

impl AuthRequestStorageFixture for Memory {
    fn auth_request_storage(&self) -> &dyn AuthRequestStorage {
        &self.0
    }
}

run_auth_request_storage_contract_tests!(Memory);

/// The memory store with `clear` reported as scoped, which it is not, so the
/// scoped cases are shown to fail a store that clears everything.
struct ClaimsScoped(MemoryAuthRequestStorage);

#[async_trait]
impl Fixture for ClaimsScoped {
    async fn new() -> Self {
        Self(MemoryAuthRequestStorage::new())
    }
}

impl AuthRequestStorageFixture for ClaimsScoped {
    fn auth_request_storage(&self) -> &dyn AuthRequestStorage {
        &self.0
    }

    fn clear_scope(&self) -> ClearScope {
        ClearScope::Scoped
    }
}

#[test]
#[should_panic(expected = "must not cancel another user's sign-in")]
fn the_scoped_clear_case_fails_a_store_that_clears_everything() {
    udibo_oauth2_testing::contract::block_on(async {
        let fixture = <ClaimsScoped as Fixture>::new().await;
        udibo_oauth2_testing::contract::auth_request_storage::scoped_clear_leaves_every_in_progress_record(&fixture).await;
    });
}

mod attribute_form {
    use super::*;

    run_auth_request_storage_contract_tests!(Memory, allow(dead_code));
}
