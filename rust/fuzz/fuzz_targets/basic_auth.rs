#![no_main]

use libfuzzer_sys::fuzz_target;
use udibo_oauth2::basic_auth::{encode_basic_auth, parse_basic_auth, try_parse_basic_auth};

fuzz_target!(|header: &str| {
    let parsed = parse_basic_auth(Some(header));
    assert_eq!(parsed.is_ok(), try_parse_basic_auth(Some(header)).is_some());
    if let Ok(auth) = parsed {
        let again = parse_basic_auth(Some(&encode_basic_auth(&auth.name, &auth.pass)))
            .expect("an encoded pair parses");
        assert_eq!(again.name, auth.name);
        assert_eq!(again.pass, auth.pass);
    }
});
