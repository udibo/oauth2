#![no_main]

use libfuzzer_sys::fuzz_target;
use udibo_oauth2_identity::migration::parse_phc;

fuzz_target!(|phc: &str| {
    let _ = parse_phc(phc);
});
