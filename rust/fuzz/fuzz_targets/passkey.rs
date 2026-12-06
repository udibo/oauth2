#![no_main]

use libfuzzer_sys::fuzz_target;
use udibo_oauth2_identity::fuzzing::passkey_bytes;

fuzz_target!(|input: &[u8]| passkey_bytes(input));
