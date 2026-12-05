//! The identity contract suites against the in-memory stores.
#![cfg(feature = "identity")]

use udibo_oauth2::services::async_trait;
use udibo_oauth2_identity::token_flow::{MemoryTokenFlowStore, TokenFlowStore};
use udibo_oauth2_testing::contract::{
    Fixture, TokenFlowStoreFixture, run_token_flow_store_contract_tests,
};

struct Memory {
    token_flow: MemoryTokenFlowStore,
}

#[async_trait]
impl Fixture for Memory {
    async fn new() -> Self {
        Self {
            token_flow: MemoryTokenFlowStore::new(),
        }
    }
}

impl TokenFlowStoreFixture for Memory {
    fn token_flow_store(&self) -> &dyn TokenFlowStore {
        &self.token_flow
    }
}

run_token_flow_store_contract_tests!(Memory);

mod attribute_form {
    use super::*;

    run_token_flow_store_contract_tests!(Memory, allow(dead_code));
}
