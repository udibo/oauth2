#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use serde_json::{Map, Value};
use udibo_oauth2::authorization::signing_keys::{VerifyJwtOptions, verify_jwt};
use udibo_oauth2_fuzz::ES256_PUBLIC_JWK;

static JWK: LazyLock<Map<String, Value>> =
    LazyLock::new(|| serde_json::from_str(ES256_PUBLIC_JWK).expect("fixture JWK parses"));

fuzz_target!(|jwt: &str| {
    let options = VerifyJwtOptions::default().ignoring_expiration();
    let _ = verify_jwt(jwt, &JWK, &options);
    let _ = verify_jwt(jwt, &JWK, &VerifyJwtOptions::default());
});
