//! Every contract suite against the in-memory stores.

mod common;

use common::Memory;
use udibo_oauth2_testing::contract::{
    run_authorization_code_service_contract_tests, run_client_service_contract_tests,
    run_code_exchange_contract_tests, run_device_authorization_service_contract_tests,
    run_device_code_exchange_contract_tests, run_dpop_replay_store_contract_tests,
    run_dpop_token_storage_contract_tests, run_token_exchange_contract_tests,
    run_token_generator_contract_tests, run_token_policy_contract_tests,
    run_token_reader_contract_tests, run_token_rotation_contract_tests,
    run_token_store_contract_tests, run_user_service_contract_tests,
};

run_user_service_contract_tests!(Memory);
run_client_service_contract_tests!(Memory);
run_authorization_code_service_contract_tests!(Memory);
run_device_authorization_service_contract_tests!(Memory);
run_token_store_contract_tests!(Memory);
run_token_policy_contract_tests!(Memory);
run_token_generator_contract_tests!(Memory);
run_dpop_token_storage_contract_tests!(Memory);
run_token_exchange_contract_tests!(Memory);
run_code_exchange_contract_tests!(Memory);
run_device_code_exchange_contract_tests!(Memory);
run_token_rotation_contract_tests!(Memory);
run_token_reader_contract_tests!(Memory);
run_dpop_replay_store_contract_tests!(Memory);

/// The attribute form type-checks each case as an `async fn` under the
/// attribute; `allow(dead_code)` compiles them without running them.
mod attribute_form {
    use super::*;

    run_user_service_contract_tests!(Memory, allow(dead_code));
    run_client_service_contract_tests!(Memory, allow(dead_code));
    run_authorization_code_service_contract_tests!(Memory, allow(dead_code));
    run_device_authorization_service_contract_tests!(Memory, allow(dead_code));
    run_token_store_contract_tests!(Memory, allow(dead_code));
    run_token_policy_contract_tests!(Memory, allow(dead_code));
    run_token_generator_contract_tests!(Memory, allow(dead_code));
    run_dpop_token_storage_contract_tests!(Memory, allow(dead_code));
    run_token_exchange_contract_tests!(Memory, allow(dead_code));
    run_code_exchange_contract_tests!(Memory, allow(dead_code));
    run_device_code_exchange_contract_tests!(Memory, allow(dead_code));
    run_token_rotation_contract_tests!(Memory, allow(dead_code));
    run_token_reader_contract_tests!(Memory, allow(dead_code));
    run_dpop_replay_store_contract_tests!(Memory, allow(dead_code));
}
