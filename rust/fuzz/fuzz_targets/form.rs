#![no_main]

use libfuzzer_sys::fuzz_target;
use udibo_oauth2::authorization::grants::parse_scope;
use udibo_oauth2::authorization::{Form, parse_authentication_request, parse_authorize_parameters};

fuzz_target!(|body: &[u8]| {
    let form = Form::parse(body);
    let _ = parse_authorize_parameters(&form);
    let _ = parse_authentication_request(&form, &["none", "login", "consent", "select_account"]);
    let _ = parse_scope(form.get("scope"));
    for (name, _) in form.iter() {
        assert_eq!(form.get(name).is_some(), form.has(name));
    }
});
